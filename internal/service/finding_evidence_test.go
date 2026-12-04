package service

import (
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/learning"
)

func TestEvidence(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	f := learning.Finding{Method: "POST", Path: "/api/*/save", Rules: []learning.Rule{{ID: 930120}}, FirstSeen: now.Add(-48 * time.Hour), LastSeen: now}
	base := events.Event{Method: "POST", Path: "/api/123456/save", Time: now, ClientIP: "198.51.100.2", AnomalyScore: 5, Matches: []engine.Match{{RuleID: 930120, Targets: []string{"ARGS_NAMES:json.config"}}}}
	for _, name := range []string{"json.config", "json.a[1]", "$(curl attack)", "a;id", string(make([]byte, 65))} {
		ev := base
		ev.Matches = []engine.Match{{RuleID: 930120, Targets: []string{"ARGS_NAMES:" + name}}}
		got := findingEvidence(f, []events.Event{ev})
		want := name == "json.config" || name == "json.a[1]"
		if got.PlainNames != want || !got.NameOnly || got.Samples != 1 {
			t.Fatalf("%q %+v", name, got)
		}
	}
	old := base
	old.Time = now.Add(-24 * time.Hour)
	wrongMethod := base
	wrongMethod.Method = "GET"
	wrongPath := base
	wrongPath.Path = "/api/123456/save/more"
	wrongRule := base
	wrongRule.Matches = []engine.Match{{RuleID: 941100}}
	multi := base
	multi.HeaderNames = []string{"Cookie"}
	multi.Matches = append(append([]engine.Match{}, base.Matches...), engine.Match{RuleID: 942100, Targets: []string{"ARGS:q"}})
	multi.AnomalyScore = 15
	got := findingEvidence(f, []events.Event{old, wrongMethod, wrongPath, wrongRule, multi})
	if got.Samples != 2 || got.Days != 2 || !got.OutsideMultiFamily || got.UnknownMultiFamily || !got.MultiFamily || got.MaxScore != 15 || got.NameOnly {
		t.Fatalf("correlation %+v", got)
	}
	empty := findingEvidence(f, nil)
	if empty.Samples != 0 || empty.NameOnly || empty.PlainNames || empty.MaxScore != 0 {
		t.Fatal(empty)
	}
}
