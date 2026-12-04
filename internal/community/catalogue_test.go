package community

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
)

func catalogueTest(t *testing.T) (*CatalogueVerifier, ed25519.PrivateKey, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "catalogue.json")
	v, err := OpenCatalogueVerifier(path, map[string]ed25519.PublicKey{"current": pub}, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	return v, key, path
}
func catSample() Catalogue {
	p := sample().runtimeProfile()
	bundled, _ := profiles.Get(p.ID)
	p.Version = bundled.Version + 1
	return Catalogue{Schema: CatalogueSchema, Version: 1, IssuedAt: time.Now().Unix() - 10, ExpiresAt: time.Now().Unix() + 3600, Profiles: []profiles.Profile{p}}
}
func verifyCat(v *CatalogueVerifier, key ed25519.PrivateKey, c Catalogue) (Catalogue, error) {
	b, _ := json.Marshal(c)
	return v.VerifyAndRemember(b, "current", ed25519.Sign(key, append([]byte(CatalogueSchema+"\n"), b...)))
}
func TestCatalogueSignatureRuntimeGateAndLimits(t *testing.T) {
	v, key, _ := catalogueTest(t)
	c := catSample()
	b, _ := json.Marshal(c)
	sig := ed25519.Sign(key, append([]byte(CatalogueSchema+"\n"), b...))
	if _, err := v.VerifyAndRemember(b, "other", sig); err == nil {
		t.Fatal("unknown key")
	}
	tamper := append([]byte{}, b...)
	tamper[len(tamper)-2] = 'x'
	if _, err := v.VerifyAndRemember(tamper, "current", sig); err == nil {
		t.Fatal("tampered")
	}
	for name, mutate := range map[string]func(*Catalogue){
		"expired": func(c *Catalogue) { c.ExpiresAt = c.IssuedAt }, "future": func(c *Catalogue) { c.IssuedAt = time.Now().Unix() + 100 },
		"schema": func(c *Catalogue) { c.Schema = "wrong" }, "wildcard": func(c *Catalogue) { c.Profiles[0].Exceptions[0].Path = "/*" },
		"rule":       func(c *Catalogue) { c.Profiles[0].Exceptions[0].Rules = []int{949110} },
		"reason":     func(c *Catalogue) { c.Profiles[0].Exceptions[0].Reason = "bad" },
		"methods":    func(c *Catalogue) { c.Profiles[0].Methods = json.RawMessage(`"app"`) },
		"secret":     func(c *Catalogue) { c.Profiles[0].Exceptions[0].TargetClass = "secret" },
		"plugin":     func(c *Catalogue) { c.Profiles[0].CRSPlugin = "wordpress" },
		"duplicates": func(c *Catalogue) { c.Profiles = append(c.Profiles, c.Profiles[0]) },
		"large":      func(c *Catalogue) { c.Profiles[0].Name = string(make([]byte, MaxCatalogueBytes)) },
	} {
		t.Run(name, func(t *testing.T) {
			q := catSample()
			mutate(&q)
			if _, err := verifyCat(v, key, q); err == nil {
				t.Fatal("accepted signed unsafe catalogue")
			}
		})
	}
	for _, wire := range [][]byte{append(b, []byte("{}")...), []byte(`{"schema":"x","schema":"x"}`), []byte(`{"Schema":"x"}`)} {
		s := ed25519.Sign(key, append([]byte(CatalogueSchema+"\n"), wire...))
		if _, err := v.VerifyAndRemember(wire, "current", s); err == nil {
			t.Fatal("JSON schema")
		}
	}
	if _, err := v.VerifyAndRemember(b, "current", sig); err != nil {
		t.Fatal(err)
	}
}
func TestCataloguePersistentRollbackEquivocationRemoval(t *testing.T) {
	v, key, path := catalogueTest(t)
	c := catSample()
	c.Version = 10
	if _, err := verifyCat(v, key, c); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyCat(v, key, c); err != nil {
		t.Fatal("idempotent", err)
	}
	v.Close()
	v2, err := OpenCatalogueVerifier(path, map[string]ed25519.PublicKey{"current": key.Public().(ed25519.PublicKey)}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()
	q := c
	q.Version = 9
	if _, err := verifyCat(v2, key, q); err != ErrRollback {
		t.Fatal("rollback", err)
	}
	q = c
	q.ExpiresAt++
	if _, err := verifyCat(v2, key, q); err != ErrRollback {
		t.Fatal("equivocation", err)
	}
	q = catSample()
	q.Version = 11
	q.Profiles[0].Exceptions[0].Reason = "This changed reason must increment the profile version."
	if _, err := verifyCat(v2, key, q); err != ErrRollback {
		t.Fatal("profile version reuse", err)
	}
	q = catSample()
	q.Version = 11
	q.Profiles = []profiles.Profile{}
	if _, err := verifyCat(v2, key, q); err != nil {
		t.Fatal(err)
	}
	q = catSample()
	q.Version = 12
	q.Profiles[0].Version--
	if _, err := verifyCat(v2, key, q); err != ErrRollback {
		t.Fatal("removed pin lost", err)
	}
	q.Profiles[0].Version += 2
	if _, err := verifyCat(v2, key, q); err != nil {
		t.Fatal(err)
	}
	v2.Close()
	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCatalogueVerifier(path, map[string]ed25519.PublicKey{"current": key.Public().(ed25519.PublicKey)}, 1); err == nil {
		t.Fatal("corrupt high water reset")
	}
}
func TestStoreFailureNeverReturnsCatalogue(t *testing.T) {
	v, key, path := catalogueTest(t)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyCat(v, key, catSample()); err != ErrStore {
		t.Fatal("unpersisted accepted", err)
	}
}
func TestStrictJSONDuplicatesDepthNullAndCase(t *testing.T) {
	var p Proposal
	for _, b := range []string{`{"schema":null}`, `{"Schema":"x"}`, `{"rules":[null]}`, `{"schema":"a","schema":"b"}`, `{} {}`} {
		if strictJSON([]byte(b), &p, 4096) == nil {
			t.Fatal(b)
		}
	}
}
