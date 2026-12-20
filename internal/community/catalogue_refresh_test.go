package community

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
)

// Community updates appear in To do only if the plugin knows the catalogue
// without the admin pressing "Check for updates": it fetches it on its own,
// shortly after the start and then twice a day. A failed automatic fetch keeps
// a catalogue that is still valid instead of hiding its updates for hours.
func TestClientFetchesTheCatalogueOnItsOwn(t *testing.T) {
	first, every, retry := catalogueFirstFetch, catalogueEvery, catalogueRetry
	catalogueFirstFetch, catalogueEvery, catalogueRetry = 20*time.Millisecond, 60*time.Millisecond, 40*time.Millisecond
	t.Cleanup(func() { catalogueFirstFetch, catalogueEvery, catalogueRetry = first, every, retry })

	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	bundled, _ := profiles.Get("immich")
	entry := addition("immich", bundled.Version).runtimeProfile()
	now := time.Now().Unix()
	payload, _ := json.Marshal(Catalogue{Schema: CatalogueSchema, Version: 1, IssuedAt: now - 1, Publishers: selfPublished("k", key), Profiles: []profiles.Profile{entry}})
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(CatalogueSchema+"\n"), payload...)))
	var hits, failing, none atomic.Int32
	none.Store(1)
	rt := clientTransport(func(r *http.Request) (*http.Response, error) {
		hits.Add(1)
		if none.Load() == 1 {
			return &http.Response{StatusCode: 404, Body: io.NopCloser(bytes.NewReader(nil)), Header: http.Header{}, Request: r}, nil
		}
		if failing.Load() == 1 {
			return &http.Response{StatusCode: 503, Body: io.NopCloser(bytes.NewReader(nil)), Header: http.Header{}, Request: r}, nil
		}
		h := http.Header{}
		h.Set("X-WAF-Catalogue-Key", "k")
		h.Set("X-WAF-Catalogue-Signature", sig)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(payload)), Header: h, ContentLength: int64(len(payload)), Request: r}, nil
	})
	c := OpenClient(t.TempDir(), &OperatorSettings{CatalogueURL: "https://broker.example/v1/catalogue", Keys: map[string]string{"k": base64.StdEncoding.EncodeToString(pub)}, MinimumListVersion: 1}, rt)
	defer c.Close()
	// Generous: each fetched catalogue passes the attack test first, which
	// takes seconds under -race on a busy machine (5 s were too short there).
	wait := func(cond func() bool, what string) {
		t.Helper()
		for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			if cond() {
				return
			}
		}
		t.Fatal(what)
	}
	// Nothing published yet (404) is the normal state before the first update, not an error.
	wait(func() bool { return hits.Load() >= 1 }, "catalogue not fetched without a button")
	if st := c.Status(); st.CatalogueReady || st.Error != "" {
		t.Fatalf("no catalogue yet: %+v", st)
	}
	if err := c.Refresh(context.Background()); err != nil || c.Status().Error != "" {
		t.Fatalf("a manual check without a published catalogue is not a failure: %v %q", err, c.Status().Error)
	}
	none.Store(0)
	wait(func() bool { return c.Status().CatalogueReady }, "published catalogue not fetched")
	if st := c.Status(); len(st.Offers) != 1 || st.Offers[0].ID != "immich" || st.Offers[0].Version != bundled.Version+1 {
		t.Fatalf("offers: %+v", st.Offers)
	}
	failing.Store(1)
	before := hits.Load()
	wait(func() bool { return hits.Load() >= before+2 }, "no further automatic fetch")
	if st := c.Status(); !st.CatalogueReady || st.Error != "" {
		t.Fatalf("a failed automatic fetch hid a valid catalogue: %+v", st)
	}
	// A manual check that finds nothing published keeps the catalogue verified
	// before.
	failing.Store(0)
	none.Store(1)
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := c.Status(); !st.CatalogueReady || st.Error != "" || len(st.Offers) != 1 {
		t.Fatalf("a manual check (404) hid a valid catalogue: %+v", st)
	}
	c.Close()
	closed := hits.Load()
	time.Sleep(150 * time.Millisecond)
	if hits.Load() != closed {
		t.Fatal("fetching after Close")
	}
}
