package community

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testKey is the root and publisher key of tests that need only one key.
var testKey = ed25519.NewKeyFromSeed([]byte("zoraxy-waf-plugin-test-root-key!"))

// selfPublished is the publisher list tests use: the root key lists itself
// as the only publisher under the same id.
func selfPublished(id string, key ed25519.PrivateKey) PublisherEnvelope {
	pub := key.Public().(ed25519.PublicKey)
	e, err := SignPublishers(PublisherList{Version: 1, Publishers: map[string]string{id: base64.StdEncoding.EncodeToString(pub)}}, id, key)
	if err != nil {
		panic(err)
	}
	return e
}

type keyPair struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newKey(t *testing.T) keyPair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{pub, priv}
}

func list(t *testing.T, root keyPair, version int64, publishers map[string]keyPair) PublisherEnvelope {
	t.Helper()
	m := map[string]string{}
	for id, k := range publishers {
		m[id] = base64.StdEncoding.EncodeToString(k.pub)
	}
	e, err := SignPublishers(PublisherList{Version: version, Publishers: m}, "root-1", root.priv)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func signedBy(t *testing.T, c Catalogue, key keyPair) ([]byte, []byte) {
	t.Helper()
	b, err := canonical(c)
	if err != nil {
		t.Fatal(err)
	}
	return b, ed25519.Sign(key.priv, append([]byte(CatalogueSchema+"\n"), b...))
}

// The plugin pins only the root key. The root key signs the list of
// publisher keys, which travels inside the catalogue; any key on the list
// signs catalogues. A list may never go back to an older version, so a
// removed publisher stays removed.
func TestCataloguePublishersComeFromTheRootSignedList(t *testing.T) {
	root, alice, bob := newKey(t), newKey(t), newKey(t)
	path := filepath.Join(t.TempDir(), "state.json")
	open := func() *CatalogueVerifier {
		v, err := OpenCatalogueVerifier(path, map[string]ed25519.PublicKey{"root-1": root.pub}, 1)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := open()
	c := catSample()
	c.Publishers = list(t, root, 1, map[string]keyPair{"publisher-1": alice})
	b, sig := signedBy(t, c, alice)
	if _, ok := v.Signed(b, "publisher-1", sig); !ok {
		t.Fatal("a catalogue signed by a listed publisher must be accepted")
	}
	if _, err := v.VerifyAndRemember(b, "publisher-1", sig); err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyAndRemember(b, "publisher-2", sig); err == nil {
		t.Fatal("a key id that is not on the list must be refused")
	}
	// The root key itself signs only the list.
	rb, rsig := signedBy(t, c, root)
	if _, err := v.VerifyAndRemember(rb, "root-1", rsig); err == nil {
		t.Fatal("the root key is not a publisher unless the list names it")
	}
	// A list signed by anyone but the root key is refused.
	forged := c
	forged.Version = 2
	forged.Publishers = list(t, alice, 2, map[string]keyPair{"publisher-1": alice, "publisher-2": bob})
	fb, fsig := signedBy(t, forged, bob)
	if _, err := v.VerifyAndRemember(fb, "publisher-2", fsig); err == nil {
		t.Fatal("a list signed by a publisher key must be refused")
	}
	// A key added to a signed list after signing is refused.
	tampered := c
	tampered.Version = 2
	tampered.Publishers = list(t, root, 2, map[string]keyPair{"publisher-1": alice})
	tampered.Publishers.List.Publishers = map[string]string{"publisher-1": base64.StdEncoding.EncodeToString(alice.pub), "publisher-2": base64.StdEncoding.EncodeToString(bob.pub)}
	tb, tsig := signedBy(t, tampered, bob)
	if _, err := v.VerifyAndRemember(tb, "publisher-2", tsig); err == nil {
		t.Fatal("a list changed after the root signed it must be refused")
	}
	// The root key removes alice and adds bob (list version 2).
	next := c
	next.Version = 2
	next.Publishers = list(t, root, 2, map[string]keyPair{"publisher-2": bob})
	nb, nsig := signedBy(t, next, bob)
	if _, err := v.VerifyAndRemember(nb, "publisher-2", nsig); err != nil {
		t.Fatal(err)
	}
	v.Close()
	// After a restart, alice with the old list is still refused, also with a
	// newer catalogue version.
	v = open()
	defer v.Close()
	stale := c
	stale.Version = 3
	sb, ssig := signedBy(t, stale, alice)
	if _, ok := v.Signed(sb, "publisher-1", ssig); ok {
		t.Fatal("an older publisher list must not reach the attack test")
	}
	if _, err := v.VerifyAndRemember(sb, "publisher-1", ssig); err != ErrRollback {
		t.Fatalf("an older publisher list must be refused as a rollback: %v", err)
	}
}

// A catalogue stays valid until a newer one replaces it: there is no expiry
// the maintainer has to beat by signing again.
func TestCatalogueHasNoExpiry(t *testing.T) {
	v, key, _ := catalogueTest(t)
	c := catSample()
	c.IssuedAt = time.Now().Add(-400 * 24 * time.Hour).Unix()
	if _, err := verifyCat(v, key, c); err != nil {
		t.Fatalf("an old catalogue that nothing replaced must stay valid: %v", err)
	}
	b, _ := canonical(c)
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) != nil {
		t.Fatal("payload")
	}
	if _, ok := raw["expires_at"]; ok {
		t.Fatal("the catalogue carries no expiry")
	}
	raw["expires_at"] = json.RawMessage(`1`)
	withExpiry, _ := json.Marshal(raw)
	if _, err := ValidateCataloguePayload(withExpiry, time.Now()); err == nil {
		t.Fatal("an expiry field is not part of the format")
	}
}

// The publisher list has a bounded, exact shape.
func TestPublisherListShape(t *testing.T) {
	root := newKey(t)
	k := base64.StdEncoding.EncodeToString(root.pub)
	for name, l := range map[string]PublisherList{
		"no publishers":  {Version: 1, Publishers: map[string]string{}},
		"version zero":   {Version: 0, Publishers: map[string]string{"publisher-1": k}},
		"bad id":         {Version: 1, Publishers: map[string]string{"Publisher": k}},
		"short key":      {Version: 1, Publishers: map[string]string{"publisher-1": k[:20]}},
		"too many":       {Version: 1, Publishers: map[string]string{"a1": k, "a2": k, "a3": k, "a4": k, "a5": k, "a6": k, "a7": k, "a8": k, "a9": k}},
		"padded oddly":   {Version: 1, Publishers: map[string]string{"publisher-1": k[:42] + "B="}},
		"version beyond": {Version: 1000000001, Publishers: map[string]string{"publisher-1": k}},
	} {
		if _, err := SignPublishers(l, "root-1", root.priv); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
	if _, err := SignPublishers(PublisherList{Version: 1, Publishers: map[string]string{"publisher-1": k}}, "Root", root.priv); err == nil {
		t.Error("a root key id must be a valid id")
	}
}

// A publisher key that leaked can sign the highest catalogue and entry
// versions. The root key's newer list still replaces that catalogue, and the
// removed key's catalogues stay refused, also after a restart.
func TestNewerPublisherListOutranksAnyCatalogueVersion(t *testing.T) {
	root, alice, bob := newKey(t), newKey(t), newKey(t)
	path := filepath.Join(t.TempDir(), "state.json")
	open := func() *CatalogueVerifier {
		v, err := OpenCatalogueVerifier(path, map[string]ed25519.PublicKey{"root-1": root.pub}, 1)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := open()
	both := list(t, root, 1, map[string]keyPair{"publisher-1": alice, "publisher-2": bob})
	good := catSample()
	good.Version, good.Publishers = 7, both
	gb, gsig := signedBy(t, good, alice)
	if _, err := v.VerifyAndRemember(gb, "publisher-1", gsig); err != nil {
		t.Fatal(err)
	}
	leaked := catSample()
	leaked.Version, leaked.Publishers = 1000000000, both
	leaked.Profiles[0].Version = 1000000
	lb, lsig := signedBy(t, leaked, bob)
	if _, err := v.VerifyAndRemember(lb, "publisher-2", lsig); err != nil {
		t.Fatal(err)
	}
	// The root key removes bob; alice publishes with ordinary versions.
	fixed := catSample()
	fixed.Version, fixed.Publishers = 8, list(t, root, 2, map[string]keyPair{"publisher-1": alice})
	fb, fsig := signedBy(t, fixed, alice)
	if _, ok := v.Signed(fb, "publisher-1", fsig); !ok {
		t.Fatal("a newer publisher list must reach the attack test whatever the versions")
	}
	if _, err := v.VerifyAndRemember(fb, "publisher-1", fsig); err != nil {
		t.Fatalf("a newer publisher list must replace the leaked catalogue: %v", err)
	}
	if _, err := v.VerifyAndRemember(lb, "publisher-2", lsig); err != ErrRollback {
		t.Fatalf("the removed key's catalogue must stay refused: %v", err)
	}
	older := fixed
	older.Version = 7
	ob, osig := signedBy(t, older, alice)
	if _, err := v.VerifyAndRemember(ob, "publisher-1", osig); err != ErrRollback {
		t.Fatalf("under the same list the catalogue version still only goes up: %v", err)
	}
	v.Close()
	v = open()
	defer v.Close()
	if _, err := v.VerifyAndRemember(lb, "publisher-2", lsig); err != ErrRollback {
		t.Fatalf("after a restart the removed key's catalogue must stay refused: %v", err)
	}
	if _, err := v.VerifyAndRemember(fb, "publisher-1", fsig); err != nil {
		t.Fatalf("the current catalogue may be downloaded again: %v", err)
	}
}

// Two different lists under one version: the first one seen wins, so a list
// the root key signed by mistake cannot bring a removed publisher back.
func TestOtherListUnderTheSameVersionIsRefused(t *testing.T) {
	root, alice, bob := newKey(t), newKey(t), newKey(t)
	path := filepath.Join(t.TempDir(), "state.json")
	v, err := OpenCatalogueVerifier(path, map[string]ed25519.PublicKey{"root-1": root.pub}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { v.Close() }()
	c := catSample()
	c.Publishers = list(t, root, 2, map[string]keyPair{"publisher-2": bob})
	b, sig := signedBy(t, c, bob)
	if _, err := v.VerifyAndRemember(b, "publisher-2", sig); err != nil {
		t.Fatal(err)
	}
	other := catSample()
	other.Version, other.Publishers = 2, list(t, root, 2, map[string]keyPair{"publisher-1": alice, "publisher-2": bob})
	ob, osig := signedBy(t, other, alice)
	if _, ok := v.Signed(ob, "publisher-1", osig); ok {
		t.Fatal("another list under the same version must not reach the attack test")
	}
	if _, err := v.VerifyAndRemember(ob, "publisher-1", osig); err != ErrRollback {
		t.Fatalf("another list under the same version must be refused: %v", err)
	}
	v.Close()
	v, err = OpenCatalogueVerifier(path, map[string]ed25519.PublicKey{"root-1": root.pub}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyAndRemember(ob, "publisher-1", osig); err != ErrRollback {
		t.Fatalf("after a restart another list under the same version must stay refused: %v", err)
	}
}

// The emergency lever: after the root key signed a newer list, a minimum list
// version makes even a fresh installation refuse the removed key's catalogue,
// whatever its catalogue version.
func TestMinimumListVersionRefusesOlderListsEvenWhenFresh(t *testing.T) {
	root, alice, bob := newKey(t), newKey(t), newKey(t)
	v, err := OpenCatalogueVerifier(filepath.Join(t.TempDir(), "state.json"), map[string]ed25519.PublicKey{"root-1": root.pub}, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	leaked := catSample()
	leaked.Version, leaked.Publishers = 1000000000, list(t, root, 1, map[string]keyPair{"publisher-1": alice, "publisher-2": bob})
	lb, lsig := signedBy(t, leaked, bob)
	if _, err := v.VerifyAndRemember(lb, "publisher-2", lsig); err != ErrRollback {
		t.Fatalf("a list below the minimum must be refused: %v", err)
	}
	fixed := catSample()
	fixed.Version, fixed.Publishers = 8, list(t, root, 2, map[string]keyPair{"publisher-1": alice})
	fb, fsig := signedBy(t, fixed, alice)
	if _, err := v.VerifyAndRemember(fb, "publisher-1", fsig); err != nil {
		t.Fatal(err)
	}
}

// State written before publisher lists existed keeps its catalogue and entry
// versions: the first catalogue with a list does not reset them.
func TestFirstListKeepsVersionsFromBeforeLists(t *testing.T) {
	root, alice := newKey(t), newKey(t)
	path := filepath.Join(t.TempDir(), "state.json")
	c := catSample()
	b, _ := canonical(c.Profiles[0])
	old := catalogueState{Schema: "waf-profile-catalogue-state/v1", Version: 40, Digest: strings.Repeat("a", 64), Pins: map[string]profilePin{c.Profiles[0].ID: {Version: c.Profiles[0].Version + 1, Digest: digest("waf-profile/v1\n", b)}}}
	raw, _ := json.Marshal(old)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	v, err := OpenCatalogueVerifier(path, map[string]ed25519.PublicKey{"root-1": root.pub}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	c.Publishers = list(t, root, 1, map[string]keyPair{"publisher-1": alice})
	c.Version = 3
	lb, lsig := signedBy(t, c, alice)
	if _, err := v.VerifyAndRemember(lb, "publisher-1", lsig); err != ErrRollback {
		t.Fatalf("an older catalogue version must stay refused across the first list: %v", err)
	}
	c.Version = 41
	lb, lsig = signedBy(t, c, alice)
	if _, err := v.VerifyAndRemember(lb, "publisher-1", lsig); err != ErrRollback {
		t.Fatalf("an older entry version must stay refused across the first list: %v", err)
	}
	c.Profiles[0].Version += 2
	lb, lsig = signedBy(t, c, alice)
	if _, err := v.VerifyAndRemember(lb, "publisher-1", lsig); err != nil {
		t.Fatal(err)
	}
}

// State from before publisher lists with versions nobody can beat does not
// block an installation for good: a list from version 2 on resets them.
func TestLaterListResetsUnbeatableVersionsFromBeforeLists(t *testing.T) {
	root, alice := newKey(t), newKey(t)
	path := filepath.Join(t.TempDir(), "state.json")
	raw, _ := json.Marshal(catalogueState{Schema: "waf-profile-catalogue-state/v1", Version: 1000000000, Digest: strings.Repeat("a", 64), Pins: map[string]profilePin{}})
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	v, err := OpenCatalogueVerifier(path, map[string]ed25519.PublicKey{"root-1": root.pub}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	c := catSample()
	c.Version, c.Publishers = 8, list(t, root, 1, map[string]keyPair{"publisher-1": alice})
	b, sig := signedBy(t, c, alice)
	if _, err := v.VerifyAndRemember(b, "publisher-1", sig); err != ErrRollback {
		t.Fatalf("list version 1 keeps the versions from before lists: %v", err)
	}
	c.Publishers = list(t, root, 2, map[string]keyPair{"publisher-1": alice})
	b, sig = signedBy(t, c, alice)
	if _, err := v.VerifyAndRemember(b, "publisher-1", sig); err != nil {
		t.Fatalf("list version 2 must reset them: %v", err)
	}
}
