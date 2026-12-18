package admin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/profiles"
	"zoraxy-waf-plugin/internal/service"
)

type communityEngine struct{}

func (communityEngine) Inspect(context.Context, *engine.Request, engine.Options) (engine.Decision, error) {
	return engine.Decision{}, nil
}
func (communityEngine) Close() error { return nil }
func (communityEngine) Capabilities() engine.Capabilities {
	return engine.Capabilities{RuleExclusions: true}
}
func (communityEngine) Health() engine.Health { return engine.Health{OK: true} }

type communityFixture struct {
	s         *service.Service
	h         http.Handler
	dir       string
	endpoint  string
	hits      atomic.Int32
	mode      atomic.Int32
	pub       ed25519.PublicKey
	priv      ed25519.PrivateKey
	transport http.RoundTripper
	payload   []byte
	sig       []byte
}

func bundledMattermostVersion() int {
	p, _ := profiles.Get("mattermost")
	return p.Version
}

// One saved line per rule (a secret field is one line for every rule).
func bundledMattermostScopes() int {
	p, _ := profiles.Get("mattermost")
	n := 0
	for _, e := range p.Exceptions {
		if e.TargetClass == profiles.ClassSecret {
			n++
		} else {
			n += len(e.Rules)
		}
	}
	return n
}

func newCommunityFixture(t *testing.T) *communityFixture {
	t.Helper()
	f := &communityFixture{dir: t.TempDir()}
	f.pub, f.priv, _ = ed25519.GenerateKey(rand.Reader)
	p := profiles.Profile{SchemaVersion: 1, ID: "mattermost", Name: "Mattermost", Version: bundledMattermostVersion() + 1, Homepage: "https://mattermost.com", Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: []profiles.Exception{{Rules: []int{942151}, Method: "POST", Path: "/api/v4/posts", Argument: "json.message", TargetClass: "sqli", Reason: "This narrowly scoped exception requires explicit administrator review."}}}
	now := time.Now().Unix()
	list, err := community.SignPublishers(community.PublisherList{Version: 1, Publishers: map[string]string{"test-key": base64.StdEncoding.EncodeToString(f.pub)}}, "test-key", f.priv)
	if err != nil {
		t.Fatal(err)
	}
	f.payload, _ = json.Marshal(community.Catalogue{Schema: community.CatalogueSchema, Version: 1, IssuedAt: now - 1, Profiles: []profiles.Profile{p}, Publishers: list})
	f.sig = ed25519.Sign(f.priv, append([]byte(community.CatalogueSchema+"\n"), f.payload...))
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		if r.URL.Path == "/v1/proposals" {
			if f.mode.Load() == 4 {
				<-r.Context().Done()
				return
			}
			w.WriteHeader(400)
			return
		}
		switch f.mode.Load() {
		case 1:
			w.WriteHeader(503)
			return
		case 2:
			w.Header().Set("Location", "/other")
			w.WriteHeader(302)
			return
		case 3:
			io.WriteString(w, strings.Repeat("x", community.MaxCatalogueBytes+1))
			return
		}
		w.Header().Set("X-WAF-Catalogue-Key", "test-key")
		w.Header().Set("X-WAF-Catalogue-Signature", base64.StdEncoding.EncodeToString(f.sig))
		w.Write(f.payload)
	}))
	t.Cleanup(ts.Close)
	f.endpoint, f.transport = ts.URL, ts.Client().Transport
	c := config.Default()
	c.Learning.ActivatedAt = time.Now().UTC()
	c.Hosts["chat.example"] = config.HostOverride{Mode: config.ModeReport, Profiles: []config.AppliedProfile{{ID: "mattermost", Version: 3, ExceptionIDs: []string{"old-profile"}}}}
	c.Hosts["other.example"] = config.HostOverride{Mode: config.ModeReport}
	c.Exceptions = []config.Exception{
		{ID: "saved", RuleID: 942151, Host: "chat.example", Method: "POST", Path: "/api/v4/posts", Argument: "json.message", Reason: "Private reason never sent", CreatedAt: time.Now().UTC(), NoExpiry: true},
		{ID: "other", RuleID: 942151, Host: "other.example", Method: "POST", Path: "/api/v4/posts", Argument: "json.message", Reason: "Other host must remain intact", Source: "profile:mattermost@3", CreatedAt: time.Now().UTC(), NoExpiry: true},
	}
	c.Exceptions = append(c.Exceptions, config.Exception{ID: "old-profile", RuleID: 933210, Host: "chat.example", Method: "POST", Path: "/api/v4/posts", Argument: "json.message", Reason: "Previous profile exception stays until explicit update", Source: "profile:mattermost@3", CreatedAt: time.Now().UTC(), NoExpiry: true})
	if err := config.Save(filepath.Join(f.dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	f.start(t)
	return f
}
func (f *communityFixture) start(t *testing.T) {
	var err error
	f.s, err = service.New(service.Options{DataDir: f.dir, MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return communityEngine{}, nil }, SetGCPercent: func(int) int { return 100 }, Community: &community.OperatorSettings{BrokerURL: f.endpoint + "/v1/proposals", CatalogueURL: f.endpoint + "/catalogue", Keys: map[string]string{"test-key": base64.StdEncoding.EncodeToString(f.pub)}, MinimumListVersion: 1}, CommunityTransport: f.transport})
	if err != nil {
		t.Fatal(err)
	}
	f.h = Handler(f.s)
	t.Cleanup(f.s.Close)
}
func (f *communityFixture) request(method, path string, body any) *httptest.ResponseRecorder {
	b := ""
	if body != nil {
		raw, _ := json.Marshal(body)
		b = string(raw)
	}
	return call(f.h, method, path, b, "trusted", "trusted")
}
func (f *communityFixture) preview(t *testing.T) service.SharePreview {
	t.Helper()
	w := f.request("GET", "/ui/api/community/preview?exception_id=saved&service=mattermost", nil)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var p service.SharePreview
	if json.Unmarshal(w.Body.Bytes(), &p) != nil {
		t.Fatal("preview JSON")
	}
	return p
}
func TestCommunityConsentPreviewDurableAndFailClosed(t *testing.T) {
	f := newCommunityFixture(t)
	p := f.preview(t)
	if strings.Contains(p.Body, "example") || strings.Contains(p.Body, "Private") || !strings.Contains(p.Body, "942151") {
		t.Fatal(p.Body)
	}
	if f.hits.Load() != 0 || !f.s.Community().Status().Enabled {
		t.Fatal("Shield must be enabled without sending before its night window")
	}
	request := map[string]any{"broker_url": p.BrokerURL, "exception_id": p.ExceptionID, "service": p.Service, "fingerprint": p.Fingerprint, "revision": p.Revision}
	if len(f.s.Community().Status().Entries) != 1 {
		t.Fatal("automatic backfill missing")
	}
	if w := f.request("POST", "/ui/api/community/consent", map[string]any{"enabled": true, "broker_url": "https://different.example/v1/proposals"}); w.Code != 409 {
		t.Fatal(w.Code)
	}
	consent := map[string]any{"enabled": true, "broker_url": f.endpoint + "/v1/proposals"}
	if w := f.request("POST", "/ui/api/community/consent", consent); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := f.request("POST", "/ui/api/community/submit", request); w.Code != 405 {
		t.Fatal("removed manual submission endpoint remains reachable", w.Code, w.Body.String())
	}
	f.s.Close()
	f.start(t)
	if st := f.s.Community().Status(); !st.Enabled || len(st.Entries) != 1 {
		t.Fatal(st)
	}
	consent["enabled"] = false
	if w := f.request("POST", "/ui/api/community/consent", consent); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if st := f.s.Community().Status(); st.Enabled || len(st.Entries) != 1 {
		t.Fatal(st)
	}
	f.s.Close()
	if err := os.WriteFile(filepath.Join(f.dir, "community", "queue.json"), []byte(`{"enabled":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	f.start(t)
	if st := f.s.Community().Status(); st.Configured || st.Enabled || st.Error == "" {
		t.Fatal(st)
	}
	if w := f.request("GET", "/ui/api/state", nil); w.Code != 200 {
		t.Fatal("community broke normal plugin")
	}
}
func TestCommunityVerifiedPreviewApplyIsolationAndConcurrentSave(t *testing.T) {
	f := newCommunityFixture(t)
	before := f.s.Current()
	if w := f.request("POST", "/ui/api/community/refresh", map[string]any{}); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	st := f.s.Community().Status()
	if !st.CatalogueReady || st.CatalogueToken == "" {
		t.Fatal(st)
	}
	path := "/ui/api/profiles/preview?host=chat.example&id=mattermost&source=community&catalogue_token=" + st.CatalogueToken
	w := f.request("GET", path, nil)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var pr service.ProfilePreview
	json.Unmarshal(w.Body.Bytes(), &pr)
	// The community entry adds one line to the bundled profile; the bundled lines stay.
	if pr.Profile.Version != bundledMattermostVersion()+1 || len(pr.Added) != bundledMattermostScopes()+1 || len(pr.Removed) != 1 || pr.Removed[0].ID != "old-profile" || pr.Added[0].Host != "chat.example" {
		t.Fatal(pr)
	}
	if f.s.Current().Revision != before.Revision {
		t.Fatal("preview changed policy")
	}
	// Two simultaneous normal saves of the reviewed revision: exactly one wins.
	req := map[string]any{"host": "chat.example", "id": "mattermost", "source": "community", "catalogue_token": st.CatalogueToken, "action": "apply", "confirm_methods": true, "revision": pr.Revision}
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	wg.Add(2)
	go func() { defer wg.Done(); codes <- f.request("POST", "/ui/api/profiles/change", req).Code }()
	go func() {
		defer wg.Done()
		c := before.Clone()
		c.Hosts["third.example"] = config.HostOverride{Mode: config.ModeReport}
		codes <- f.request("PUT", "/ui/api/config", c).Code
	}()
	wg.Wait()
	close(codes)
	counts := map[int]int{}
	for code := range codes {
		counts[code]++
	}
	if counts[200] != 1 || counts[409] != 1 {
		t.Fatal(counts)
	}
	req["revision"] = f.s.Current().Revision
	if w := f.request("POST", "/ui/api/profiles/change", req); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	c := f.s.Current()
	other := false
	for _, ex := range c.Exceptions {
		if ex.ID == "other" {
			other = ex == before.Exceptions[1]
		}
	}
	if !other || len(c.Hosts["other.example"].Profiles) != 0 || c.Hosts["chat.example"].Profiles[0].Version != bundledMattermostVersion()+1 {
		t.Fatal("cross-host mutation", c)
	}
	if w := f.request("GET", strings.Replace(path, "chat.example", "*.example", 1), nil); w.Code == 200 {
		t.Fatal("alias binding")
	}
	f.mode.Store(1)
	if w := f.request("POST", "/ui/api/community/refresh", map[string]any{}); w.Code == 200 {
		t.Fatal("failed refresh")
	}
	after := f.s.Community().Status()
	if after.CatalogueReady || len(after.Profiles) > 0 || after.VerifiedAt != st.VerifiedAt {
		t.Fatal("false freshness", after)
	}
	if w := f.request("GET", path, nil); w.Code == 200 {
		t.Fatal("stale available")
	}
}
func TestCommunityFetchBoundsAndNoRequestEndpoint(t *testing.T) {
	f := newCommunityFixture(t)
	for _, mode := range []int32{2, 3} {
		f.mode.Store(mode)
		n := f.hits.Load()
		w := f.request("POST", "/ui/api/community/refresh", map[string]any{})
		if w.Code != 503 || f.hits.Load() != n+1 || f.s.Community().Status().CatalogueReady {
			t.Fatal(mode, w.Code)
		}
	}
	n := f.hits.Load()
	if w := f.request("POST", "/ui/api/community/refresh", map[string]any{"url": "https://attacker.invalid"}); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if f.hits.Load() != n {
		t.Fatal("request controlled endpoint")
	}
}
func TestCommunityUnsupportedTuplesExplainWithoutWidening(t *testing.T) {
	f := newCommunityFixture(t)
	for _, tc := range []struct {
		method, path, arg string
		rule              int
		contains          string
	}{
		{"POST", "/private/path", "json.123", 942151, "field name contains private data"},
		{"POST", "/api/auth/validateToken", "", 920440, "not safe to publish"},
		{"POST", "/api/download/info", "json.123", 942220, "field name contains private data"},
	} {
		_, err := f.s.Apply(func(c *config.Config) error {
			ex := &c.Exceptions[0]
			ex.Method, ex.Path, ex.Argument, ex.RuleID = tc.method, tc.path, tc.arg, tc.rule
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		w := f.request("GET", "/ui/api/community/preview?exception_id=saved&service=immich", nil)
		if w.Code != 422 || !strings.Contains(w.Body.String(), tc.contains) {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if f.hits.Load() != 0 {
		t.Fatal("unsupported proposal transmitted")
	}
}

// A community update of an app the plugin bundles adds to the
// bundled profile and shows up at the host and in To do like a plugin update.
func TestCommunityUpdateAddsToBundledProfileAndIsAHostUpdate(t *testing.T) {
	f := newCommunityFixture(t)
	if w := f.request("POST", "/ui/api/community/refresh", map[string]any{}); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	st := f.s.Community().Status()
	want := bundledMattermostVersion() + 1
	if len(st.Offers) != 1 || st.Offers[0].ID != "mattermost" || st.Offers[0].Version != want || st.Offers[0].Name != "Mattermost" {
		t.Fatalf("offers: %+v", st.Offers)
	}
	state := func() service.ProfileState {
		rows, _ := f.s.HostStatuses(0)
		for _, r := range rows {
			if r.Host == "chat.example" && len(r.AppliedProfiles) == 1 {
				return r.AppliedProfiles[0]
			}
		}
		t.Fatal("chat.example has no applied profile")
		return service.ProfileState{}
	}
	ps := state()
	if !ps.UpdateAvailable || ps.UpdateSource != "community" || ps.UpdateToken != st.CatalogueToken || ps.UpdateVersion != want {
		t.Fatalf("community update not offered at the host: %+v", ps)
	}
	w := f.request("GET", "/ui/api/profiles/preview?host=chat.example&id=mattermost&source=community&catalogue_token="+st.CatalogueToken, nil)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var pr service.ProfilePreview
	json.Unmarshal(w.Body.Bytes(), &pr)
	bundled, _ := profiles.Get("mattermost")
	if string(pr.Profile.Methods) != string(bundled.Methods) || len(pr.MethodsAfter) <= len(pr.MethodsBefore) {
		t.Fatalf("methods come from the bundled profile: %s %v", pr.Profile.Methods, pr.MethodsAfter)
	}
	// The review names the whole community share on top of the shipped version.
	if pr.ShippedVersion != bundled.Version || len(pr.Community) == 0 {
		t.Fatalf("community lines of the offer: shipped v%d, %+v", pr.ShippedVersion, pr.Community)
	}
	for _, line := range pr.Community {
		for _, e := range bundled.Exceptions {
			if e.Method == line.Method && e.Path == line.Path && e.Argument == line.Argument && e.Protocol == line.Protocol && slices.Equal(e.Rules, line.Rules) {
				t.Fatalf("a shipped line counted as community: %+v", line)
			}
		}
	}
	req := map[string]any{"host": "chat.example", "id": "mattermost", "source": "community", "catalogue_token": st.CatalogueToken, "action": "apply", "confirm_methods": true, "revision": pr.Revision}
	if w := f.request("POST", "/ui/api/profiles/change", req); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	c := f.s.Current()
	lines := 0
	for _, ex := range c.Exceptions {
		if ex.Host == "chat.example" && ex.Source == fmt.Sprintf("profile:mattermost@%d", want) {
			lines++
		}
	}
	if lines != bundledMattermostScopes()+1 {
		t.Fatalf("after the community update chat.example has %d profile lines, want %d", lines, bundledMattermostScopes()+1)
	}
	for _, m := range []string{"PUT", "PATCH", "DELETE"} {
		if !slices.Contains(c.Hosts["chat.example"].Methods, m) {
			t.Fatal("bundled methods lost", c.Hosts["chat.example"].Methods)
		}
	}
	if ps := state(); ps.UpdateAvailable || ps.Modified || ps.Version != want {
		t.Fatalf("after apply: %+v", ps)
	}
}
