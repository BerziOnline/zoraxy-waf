package admin

import (
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

// The limit notices ask the same decisions as To do: silent only when every
// request of the notice belongs to a pattern the admin keeps blocked.
func TestKeptDecisionSilencesItsLimitNotices(t *testing.T) {
	s, h := setup(t)
	strictSizes(t, s, nil)
	now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	s.Events().Add(blockedUpload("a1", "/photo/albums/summer/upload", "192.168.1.8", now))
	s.Events().Add(blockedUpload("a2", "/photo/albums/summer/upload", "192.168.1.9", now.Add(time.Minute)))
	row := func(ids ...string) alerts.LimitRow {
		return alerts.LimitRow{Host: "studio.example", Method: "POST", Path: "/photo/albums/summer/upload", Reason: "body", Action: "blocked", First: now, Last: now.Add(time.Minute), Count: uint64(len(ids)), Events: ids}
	}
	if s.KeptLimit() != nil {
		t.Fatal("no decision, nothing to look up")
	}
	if w := call(h, "POST", "/ui/api/events/keep", `{"id":"a1","keep":true}`, "trusted", "trusted"); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	other := blockedUpload("s1", "/photo/albums/summer/upload", "192.168.1.8", now)
	other.ContentClass = "structured" // same address, but nobody decided about app data
	s.Events().Add(other)
	time.Sleep(decisionRefresh + 100*time.Millisecond)
	kept := s.KeptLimit()
	if kept == nil || !kept(row("a1")) || !kept(row("a1", "a2")) {
		t.Fatal("decided requests must be silent, whichever device sent them")
	}
	unknown := row("a1")
	unknown.Count = 2 // the event of one request is not known
	for name, r := range map[string]alerts.LimitRow{"one undecided": row("a1", "s1"), "one not stored": row("a1", "gone"), "one without an event": unknown, "from an older version": {Count: 1}} {
		if kept(r) {
			t.Errorf("%s: must be reported", name)
		}
	}
}

// Allowing every rule lets a rule-blocked large upload pass; the preview must
// say so and not count the limit, which already let it through.
func TestPreviewOfARuleBlockInALargeUpload(t *testing.T) {
	s, _ := setup(t)
	now := time.Now().UTC()
	ev := blockedUpload("p1", "/notes/save", "192.168.1.8", now)
	ev.Status, ev.LimitAction = 403, "blocked"
	ev.Matches = []engine.Match{{RuleID: 942100, Targets: []string{"ARGS:comment"}}}
	x := []config.Exception{{RuleID: 942100, Host: "studio.example", ExactHost: true, Method: "POST", Path: "/notes/save", PathSyntax: 2, Argument: "comment"}}
	if got := previewDecisions([]events.Event{ev}, x, s.Current(), now, nil); got["would_pass"] != 1 || got["still_blocked"] != 0 {
		t.Errorf("rule block: %+v", got)
	}
	ev.Status = 413
	if got := previewDecisions([]events.Event{ev}, x, s.Current(), now, nil); got["would_pass"] != 0 || got["still_blocked"] != 1 {
		t.Errorf("refused for its size: %+v", got)
	}
}

// The UI and the alert get the attack types from the server.
func TestMixedAttackReachesUIAndAlert(t *testing.T) {
	s, h := setup(t)
	ev := blockedUpload("m1", "/notes/save", "192.168.1.8", time.Now().UTC().Add(-time.Hour))
	ev.Status, ev.ClientIPVerified = 403, true
	ev.Matches = []engine.Match{{RuleID: 941100, Targets: []string{"ARGS:comment"}}, {RuleID: 942100, Targets: []string{"ARGS:comment"}}}
	s.Events().Add(ev)
	for _, path := range []string{"event-groups?possible=1", "events?limit=5", "events/m1"} {
		if w := call(h, "GET", "/ui/api/"+path, "", "trusted", ""); !strings.Contains(w.Body.String(), `"mixed":["Cross-site scripting (XSS)","SQL injection"]`) {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if b := s.FalseBlocks(); len(b) != 1 || len(b[0].Mixed) != 2 {
		t.Fatalf("%+v", b)
	}
}
