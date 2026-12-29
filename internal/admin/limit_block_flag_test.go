package admin

import (
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

// A request the byte policy blocked (body over the limit: 413; client paused
// while sending it: 408) or whose JSON was too complex to check (400) stays
// blocked whatever rules it also touched. It is no "flagged request" and no
// "Possible false block", and an exception for one of those rules does not let
// it pass.
func TestLimitBlockIsNoRuleFalseBlock(t *testing.T) {
	s, _ := setup(t)
	start := time.Date(2026, 1, 1, 14, 0, 0, 0, time.UTC)
	base := events.Event{Time: start, Host: "app.example", Method: "POST", Action: "blocked", ClientIPVerified: true, ClientIPChecked: true, ClientIP: "192.168.1.8", ContentClass: "structured",
		Matches: []engine.Match{{RuleID: 920350, Targets: []string{"REQUEST_HEADERS:Host"}}}}
	pause := base
	pause.ID, pause.Path, pause.Status, pause.InspectionLimit = "pause", "/pause", 408, "body_wait"
	large := base
	large.ID, large.Path, large.Status, large.InspectionLimit = "large", "/large", 413, "body"
	complex := base
	complex.ID, complex.Path, complex.Status, complex.InspectionLimit = "complex", "/pause", 400, "json_memory"
	rule := base
	rule.ID, rule.Path, rule.Status = "rule", "/rule", 403
	for _, e := range []events.Event{pause, large, complex, rule} {
		s.Events().Add(e)
	}
	if list := s.FalseBlocks(); len(list) != 1 || list[0].Path != "/rule" {
		t.Fatalf("only the rule block is a possible false block: %+v", list)
	}
	x := config.Exception{RuleID: 920350, Host: "app.example", Method: "POST", Path: "/pause", PathSyntax: 2}
	for _, ev := range []events.Event{pause, complex} {
		got := previewDecisions([]events.Event{ev}, []config.Exception{x}, s.Current(), start, nil)
		if got["would_pass"] != 0 || got["still_blocked"] != 1 {
			t.Fatalf("an exception does not unblock %s: %+v", ev.ID, got)
		}
	}
}
