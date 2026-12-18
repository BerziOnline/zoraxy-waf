package community

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
	"zoraxy-waf-plugin/internal/profiles/attackgate"
)

// A signed catalogue entry is not trusted blindly: before the plugin offers it,
// its own attack test runs on the offer with every community line of a field
// counted together. An entry that fails is neither offered nor applicable, and
// the reason is shown; the other entries of the same catalogue stay offered.
// This protects even against a stolen signing key or a maintainer who was
// talked into approving a series of small steps.
func TestCatalogueEntryFailingTheAttackTestIsNotOffered(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	bundled, _ := profiles.Get("immich")
	good := addition("immich", bundled.Version).runtimeProfile()
	// Three versions of small SQL steps on one field of an app the plugin does
	// not ship: together they switch off every SQL injection detection there.
	steps := [][]int{{942100}, {942190, 942270, 942360}, {942160, 942350, 942540}}
	notes := Proposal{Schema: ProposalSchema, Service: "notes", ProfileVersion: 2, Kind: "exception", Rules: steps[0], TargetClass: "sqli", Argument: "json.text", Method: "POST", Path: "/api/notes"}.runtimeProfile()
	for _, rules := range steps[1:] {
		line := notes.Exceptions[0]
		line.Rules = rules
		notes.Exceptions = append(notes.Exceptions, line)
	}
	now := time.Now().Unix()
	payload, _ := canonical(Catalogue{Schema: CatalogueSchema, Version: 1, IssuedAt: now - 1, Publishers: selfPublished("k", key), Profiles: []profiles.Profile{good, notes}})
	if _, err := ValidateCataloguePayload(payload, time.Now()); err != nil {
		t.Fatalf("the entries must be valid catalogue entries, so only the attack test can stop them: %v", err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(CatalogueSchema+"\n"), payload...)))
	var runs atomic.Int32
	check := CheckOffer
	CheckOffer = func(ctx context.Context, o profiles.Profile, added []profiles.Exception) error {
		runs.Add(1)
		return check(ctx, o, added)
	}
	t.Cleanup(func() { CheckOffer = check })
	rt := clientTransport(func(r *http.Request) (*http.Response, error) {
		h := http.Header{}
		h.Set("X-WAF-Catalogue-Key", "k")
		h.Set("X-WAF-Catalogue-Signature", sig)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(payload)), Header: h, ContentLength: int64(len(payload)), Request: r}, nil
	})
	c := OpenClient(t.TempDir(), &OperatorSettings{CatalogueURL: "https://broker.example/v1/catalogue", Keys: map[string]string{"k": base64.StdEncoding.EncodeToString(pub)}, MinimumListVersion: 1}, rt)
	defer c.Close()
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := c.Status()
	if !st.CatalogueReady || len(st.Offers) != 1 || st.Offers[0].ID != "immich" || len(st.Profiles) != 1 {
		t.Fatalf("only the passing entry is offered: %+v", st)
	}
	if len(st.Refused) != 1 || st.Refused[0].ID != "notes" || st.Refused[0].Version != 3 || !strings.Contains(st.Refused[0].Reason, "no SQL injection attack of the test set is blocked any more") {
		t.Fatalf("refused entry with its reason: %+v", st.Refused)
	}
	err := c.WithProfile("notes", st.CatalogueToken, func(profiles.Profile) error { t.Fatal("a refused entry must not reach preview or apply"); return nil })
	if err == nil || !strings.Contains(err.Error(), "attack test refused") {
		t.Fatalf("preview/apply of the refused entry: %v", err)
	}
	if err := c.WithProfile("immich", st.CatalogueToken, func(p profiles.Profile) error { return nil }); err != nil {
		t.Fatalf("the passing entry stays usable: %v", err)
	}
	// The same signed bytes again (the twice-daily check) are not tested again.
	before := runs.Load()
	if err := c.Refresh(context.Background()); err != nil || runs.Load() != before {
		t.Fatalf("unchanged entries are remembered: err=%v runs %d → %d", err, before, runs.Load())
	}
}

// Fail-closed: when the test cannot run, nothing is offered, and the verdict
// is not remembered, so the next check tries again.
func TestCatalogueAttackTestThatCannotRunOffersNothing(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	bundled, _ := profiles.Get("immich")
	entry := addition("immich", bundled.Version).runtimeProfile()
	now := time.Now().Unix()
	payload, _ := json.Marshal(Catalogue{Schema: CatalogueSchema, Version: 1, IssuedAt: now - 1, Publishers: selfPublished("k", key), Profiles: []profiles.Profile{entry}})
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(CatalogueSchema+"\n"), payload...)))
	check := CheckOffer
	var broken atomic.Bool
	broken.Store(true)
	CheckOffer = func(ctx context.Context, o profiles.Profile, added []profiles.Exception) error {
		if broken.Load() {
			return errors.New("engine unavailable")
		}
		return check(ctx, o, added)
	}
	t.Cleanup(func() { CheckOffer = check })
	rt := clientTransport(func(r *http.Request) (*http.Response, error) {
		h := http.Header{}
		h.Set("X-WAF-Catalogue-Key", "k")
		h.Set("X-WAF-Catalogue-Signature", sig)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(payload)), Header: h, ContentLength: int64(len(payload)), Request: r}, nil
	})
	c := OpenClient(t.TempDir(), &OperatorSettings{CatalogueURL: "https://broker.example/v1/catalogue", Keys: map[string]string{"k": base64.StdEncoding.EncodeToString(pub)}, MinimumListVersion: 1}, rt)
	defer c.Close()
	c.Refresh(context.Background())
	if st := c.Status(); len(st.Offers) != 0 || len(st.Refused) != 1 || !strings.Contains(st.Refused[0].Reason, "could not run") {
		t.Fatalf("nothing offered while the test cannot run: %+v", st)
	}
	broken.Store(false)
	c.Refresh(context.Background())
	if st := c.Status(); len(st.Offers) != 1 || len(st.Refused) != 0 {
		t.Fatalf("the next check runs the test again: %+v", st)
	}
	_ = attackgate.MaxCommunityRulesPerField
}

// The withdrawn lines of a verified catalogue reach the status; the service
// matches them against the configuration (withdrawnHits).
func TestCatalogueWithdrawnLinesReachTheStatus(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().Unix()
	w := Withdrawal{Service: "mattermost", Method: "POST", Path: "/api/v4/posts", Argument: "json.message", Rules: []int{942100}, Reason: "Withdrawn after a review of the shipped profile."}
	payload, _ := canonical(Catalogue{Schema: CatalogueSchema, Version: 1, IssuedAt: now - 1, Publishers: selfPublished("k", key), Profiles: []profiles.Profile{}, Withdrawn: []Withdrawal{w}})
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(CatalogueSchema+"\n"), payload...)))
	rt := clientTransport(func(r *http.Request) (*http.Response, error) {
		h := http.Header{}
		h.Set("X-WAF-Catalogue-Key", "k")
		h.Set("X-WAF-Catalogue-Signature", sig)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(payload)), Header: h, ContentLength: int64(len(payload)), Request: r}, nil
	})
	c := OpenClient(t.TempDir(), &OperatorSettings{CatalogueURL: "https://broker.example/v1/catalogue", Keys: map[string]string{"k": base64.StdEncoding.EncodeToString(pub)}, MinimumListVersion: 1}, rt)
	defer c.Close()
	if st := c.Status(); len(st.Withdrawn) != 0 || st.WithdrawnHits == nil {
		t.Fatalf("before a catalogue: nothing withdrawn, lists not null: %+v", st)
	}
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := c.Status(); len(st.Withdrawn) != 1 || st.Withdrawn[0].Reason != w.Reason {
		t.Fatalf("withdrawn: %+v", st.Withdrawn)
	}
}
