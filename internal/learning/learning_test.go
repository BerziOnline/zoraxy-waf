package learning

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

func TestPatternGroupsIDsOnly(t *testing.T) {
	for in, want := range map[string]string{
		"/api/v4/users/me/preferences":                     "/api/v4/users/me/preferences",
		"/api/v4/users/exampleuser000000000000002/patch":   "/api/v4/users/*/patch",
		"/api/assets/00000000-0000-4000-8000-000000000002": "/api/assets/*",
		"/posts/12345/comments":                            "/posts/*/comments",
		"/item/ab12cd34":                                   "/item/*",
		"/plugins/playbooks/api/v0/query":                  "/plugins/playbooks/api/v0/query",
		"/static/IMG_20261031_123456.jpg":                  "/static/IMG_20261031_123456.jpg",
		"/v2":                                              "/v2",
		"/":                                                "/",
	} {
		if got := Pattern(in); got != want {
			t.Errorf("Pattern(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWithLoginUsesHeaderNamesOnly(t *testing.T) {
	yes := [][]string{{"Cookie"}, {"authorization"}, {"X-Immich-User-Token"}, {"X-Api-Key"}, {"X-Session-Id"}}
	for _, h := range yes {
		if !WithLogin(h) {
			t.Errorf("%v must count as login", h)
		}
	}
	if WithLogin([]string{"User-Agent", "Accept", "Content-Type", "X-Forwarded-For"}) {
		t.Error("plain browser headers counted as login")
	}
}

func ev(path, ip string, login bool, rule int) events.Event {
	e := events.Event{ClientIPChecked: true, ID: events.NewID(), Time: time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC), Host: "mm.example", Method: "PATCH", Path: path, ClientIP: ip, HeaderNames: []string{"User-Agent"},
		Matches: []engine.Match{{RuleID: rule, Message: "Method is not allowed by policy"}, {RuleID: 949110, Message: "Inbound Anomaly Score Exceeded"}}}
	if login {
		e.HeaderNames = append(e.HeaderNames, "Cookie")
	}
	return e
}

func TestRecordGroupsCountsAndPersists(t *testing.T) {
	dir := t.TempDir()
	s := Open(dir)
	now := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	s.Observe("mm.example", now)
	s.Observe("mm.example", now.Add(time.Hour))
	s.Record("mm.example", ev("/api/v2/boards/8f3k2m9q1x7d4b6p/blocks", "198.51.100.1", true, 911100), true)
	s.Record("mm.example", ev("/api/v2/boards/zz99zz99zz99zz99/blocks", "198.51.100.2", false, 911100), false)
	s.Record("mm.example", ev("/api/v2/boards/zz99zz99zz99zz99/blocks", "198.51.100.2", false, 911100), false)
	h := s.Snapshot()["mm.example"]
	if !h.Since.Equal(now) || h.Requests != 2 || len(h.Findings) != 1 {
		t.Fatalf("host record: %+v", h)
	}
	f := h.Findings[SortedKeys(h)[0]]
	if f.Count != 3 || f.WithLogin != 1 || len(f.Clients) != 2 || f.Path != "/api/v2/boards/*/blocks" || len(f.Rules) != 1 || !f.HasRule(911100) {
		t.Fatalf("finding: %+v", f)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "learning.json"))
	for _, secret := range []string{"198.51.100.1", "Cookie"} {
		if contains := string(b); len(contains) > 0 && containsStr(contains, secret) {
			t.Fatalf("learning record stores %q", secret)
		}
	}
	again := Open(dir).Snapshot()["mm.example"]
	if again.Requests != 2 || len(again.Findings) != 1 {
		t.Fatalf("reload: %+v", again)
	}
	// Damaged file: kept aside, learning starts over, reason reported.
	os.WriteFile(filepath.Join(dir, "learning.json"), []byte("{broken"), 0o600)
	d := Open(dir)
	if d.LoadError() == "" || len(d.Snapshot()) != 0 {
		t.Fatal("damaged record not reported")
	}
	if _, err := os.Stat(filepath.Join(dir, "learning.json.broken")); err != nil {
		t.Fatal("damaged record not kept")
	}
}

func path(i int) string { return "/p" + string(rune('a'+i%26)) + string(rune('a'+i/26)) }

// At the cap, scanner findings make room for login findings; a login finding
// that cannot be kept is counted, so the host cannot graduate on lost evidence.
func TestFindingsAreCappedPerHostWithoutLosingLoginEvidence(t *testing.T) {
	s := Open(t.TempDir())
	for i := 0; i < maxFindingsPerHost+5; i++ {
		s.Record("x.example", ev(path(i), "", false, 941100), false)
	}
	h := s.Snapshot()["x.example"]
	if len(h.Findings) != maxFindingsPerHost || h.Dropped != 5 || h.DroppedLogin != 0 {
		t.Fatalf("cap: %d findings, %d dropped, %d login dropped", len(h.Findings), h.Dropped, h.DroppedLogin)
	}
	s.Record("x.example", ev("/login-finding", "", true, 941100), true)
	h = s.Snapshot()["x.example"]
	if f := h.Findings[FindingKey("PATCH", "/login-finding")]; f == nil || len(h.Findings) != maxFindingsPerHost {
		t.Fatal("login finding must evict a scanner finding")
	}
	full := Open(t.TempDir())
	for i := 0; i < maxFindingsPerHost; i++ {
		full.Record("y.example", ev(path(i), "", true, 941100), true)
	}
	full.Record("y.example", ev("/one-more", "", true, 941100), true)
	if h := full.Snapshot()["y.example"]; h.DroppedLogin != 1 {
		t.Fatalf("lost login finding not counted: %+v", h.DroppedLogin)
	}
	if !WithLoginHeader(map[string][]string{"A": nil, "X-Auth-Token": {"x"}}) || WithLoginHeader(map[string][]string{"Accept": nil}) {
		t.Fatal("WithLoginHeader")
	}
}

func TestDismissAndReset(t *testing.T) {
	s := Open(t.TempDir())
	s.Record("a.example", ev("/x", "", true, 941100), true)
	k := SortedKeys(s.Snapshot()["a.example"])[0]
	if err := s.Dismiss("a.example", k, true); err != nil || !s.Snapshot()["a.example"].Findings[k].Dismissed {
		t.Fatal("dismiss failed")
	}
	s.Reset("a.example")
	if _, ok := s.Snapshot()["a.example"]; ok {
		t.Fatal("reset kept the host")
	}
}

// Marked as attack without any login: a later request with a login is new
// evidence and reopens the finding; more requests without one do not.
func TestLoginReopensAFindingMarkedAsAttack(t *testing.T) {
	s := Open(t.TempDir())
	scan := ev("/x", "203.0.113.7", false, 941100)
	s.Record("a.example", scan, false)
	k := SortedKeys(s.Snapshot()["a.example"])[0]
	s.Dismiss("a.example", k, true)
	s.Record("a.example", ev("/x", "203.0.113.8", false, 941100), false)
	if !s.Snapshot()["a.example"].Findings[k].Dismissed {
		t.Fatal("another request without a login must not reopen")
	}
	user := ev("/x", "10.0.0.5", true, 941100)
	s.Record("a.example", user, true)
	f := s.Snapshot()["a.example"].Findings[k]
	if f.Dismissed || f.EventID != user.ID {
		t.Fatalf("a request with a login must reopen and become the example: %+v", f)
	}
	// Decided again, now with the login on record: the same rule with a
	// login stays decided, a new rule with a login reopens.
	s.Dismiss("a.example", k, true)
	s.Record("a.example", ev("/x", "10.0.0.5", true, 941100), true)
	if !s.Snapshot()["a.example"].Findings[k].Dismissed {
		t.Fatal("the same evidence must not reopen a decided finding")
	}
	last := ev("/x", "10.0.0.5", true, 942100)
	s.Record("a.example", last, true)
	if s.Snapshot()["a.example"].Findings[k].Dismissed {
		t.Fatal("a new rule with a login must reopen")
	}
	// A request without a login does not replace the login example.
	s.Record("a.example", ev("/x", "203.0.113.9", false, 941100), false)
	if s.Snapshot()["a.example"].Findings[k].EventID != last.ID {
		t.Fatal("the example must stay the request with a login")
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestOpenRemovesInterruptedWrites(t *testing.T) {
	dir := t.TempDir()
	s := Open(dir)
	s.Observe("chat.example.test", time.Now())
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "learning.json.1874195705.tmp")
	keep := filepath.Join(dir, "learning.json.broken")
	for _, f := range []string{stale, keep} {
		if err := os.WriteFile(f, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	again := Open(dir)
	if again.LoadError() != "" || len(again.Hosts()) != 1 {
		t.Fatalf("record lost: %q %d", again.LoadError(), len(again.Hosts()))
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("interrupted temp file kept")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("unrelated file removed")
	}
}

// Requests from your own network are the operator's automation, not a
// scanner: they hold the host like a login. An engine that blocks without
// naming rules leaves a finding too.
func TestLocalClientsAndRulelessDetections(t *testing.T) {
	s := Open(t.TempDir())
	s.Record("mm.example", ev("/hooks/abc", "172.16.0.40", false, 932250), false)
	s.Record("mm.example", ev("/scan", "203.0.113.9", false, 932250), false)
	crowdsec := ev("/login", "203.0.113.10", true, 0)
	crowdsec.Matches = nil
	s.Record("mm.example", crowdsec, true)
	h := s.Snapshot()["mm.example"]
	var local, scan, ruleless *Finding
	for _, f := range h.Findings {
		switch f.Path {
		case "/hooks/abc":
			local = f
		case "/scan":
			scan = f
		case "/login":
			ruleless = f
		}
	}
	if local == nil || local.Local != 1 || scan == nil || scan.Local != 0 {
		t.Fatalf("own network counted: %+v %+v", local, scan)
	}
	if ruleless == nil || len(ruleless.Rules) != 1 || ruleless.Rules[0].ID != NoRuleID || ruleless.Rules[0].Message == "" {
		t.Fatalf("a detection without rules leaves a finding: %+v", ruleless)
	}
	if evictScanner(&h) && (h.Findings[FindingKey("PATCH", "/hooks/abc")] == nil) {
		t.Fatal("a finding from your own network is never evicted as a scanner")
	}
}

// Behind another proxy every client is private: many such findings hold
// nothing, and a full host can still make room for a login finding.
func TestManyLocalFindingsMeanAProxyInFront(t *testing.T) {
	s := Open(t.TempDir())
	for i := 0; i < maxLocalFindings; i++ {
		s.Record("p.example", ev(path(i), "172.18.0.2", false, 941100), false)
	}
	if !LocalHolds(s.Snapshot()["p.example"]) {
		t.Fatal("a few findings from your own network hold the host")
	}
	s.Record("p.example", ev(path(maxLocalFindings), "172.18.0.2", false, 941100), false)
	if LocalHolds(s.Snapshot()["p.example"]) {
		t.Fatal("many findings from private addresses: a proxy in front, they must not hold the host")
	}
	for i := maxLocalFindings + 1; i < maxFindingsPerHost; i++ {
		s.Record("p.example", ev(path(i), "172.18.0.2", false, 941100), false)
	}
	s.Record("p.example", ev("/login-finding", "172.18.0.2", true, 941100), true)
	if h := s.Snapshot()["p.example"]; h.DroppedLogin != 0 || h.Findings[FindingKey("PATCH", "/login-finding")] == nil {
		t.Fatalf("a login finding must evict a local one when nothing else is left: dropped_login=%d", h.DroppedLogin)
	}
}

// Two attack types in one request and field are remembered; the same types
// spread over several requests are not (a wiki trips them one by one).
func TestFindingRemembersMixedAttack(t *testing.T) {
	s := Open(t.TempDir())
	e := ev("/api/posts", "192.168.1.8", true, 0)
	record := func(rules ...int) []string {
		e.Matches = nil
		for _, r := range rules {
			e.Matches = append(e.Matches, engine.Match{RuleID: r, Targets: []string{"ARGS:body"}})
		}
		s.Record("wiki.example", e, true)
		h := s.Snapshot()["wiki.example"]
		return h.Findings[SortedKeys(h)[0]].Mixed
	}
	if record(933160) != nil || record(941160) != nil {
		t.Fatal("one type per request is no mixed attack")
	}
	if got := record(941100, 942100); len(got) != 2 {
		t.Fatalf("%q", got)
	}
	if got := record(941160); len(got) != 2 {
		t.Fatalf("a later harmless request must not hide it: %q", got)
	}
}
