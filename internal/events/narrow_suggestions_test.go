package events_test

import (
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/fieldscope"
)

func TestUnnamedArgumentIsLearnedButNotOffered(t *testing.T) {
	e := events.Event{Host: "forms.example", Method: "POST", Path: "/save", Matches: []engine.Match{{RuleID: 933210, Targets: []string{"ARGS", "ARGS_GET:"}}}}
	parts := events.DetectionParts(e)
	if len(parts) != 1 || parts[0].Argument != "" {
		t.Fatalf("learning parts: %+v", parts)
	}
	if got := events.Suggest(e); len(got) != 0 {
		t.Fatalf("unsafe whole-request suggestion: %+v", got)
	}
}

func TestSuggestionsCoverOnlyObservedFields(t *testing.T) {
	const base = "json.payload.groups.rows."
	ev := events.Event{Host: "forms.example", RouteID: "*.example", Method: "POST", Path: "/api/420/view/12", Matches: []engine.Match{{RuleID: 933210}}}
	for _, tc := range []struct {
		name   string
		fields []string
		want   int
	}{{"single", []string{"3.value"}, 1}, {"same list", []string{"1.value", "3.value"}, 1}, {"different fields", []string{"3.value", "3.status"}, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			e := ev
			e.Matches = []engine.Match{{RuleID: 933210}}
			for _, f := range tc.fields {
				e.Matches[0].Targets = append(e.Matches[0].Targets, "ARGS:"+base+f)
			}
			got := events.Suggest(e)
			if len(got) != tc.want {
				t.Fatalf("got %+v", got)
			}
			covered := map[string]bool{}
			for _, s := range got {
				if s.Host != e.Host || s.Path != e.Path || s.Method != e.Method || !strings.HasPrefix(s.Argument, base+"*.") {
					t.Fatalf("scope: %+v", s)
				}
				x := config.Exception{ID: "field", RuleID: s.RuleID, Host: s.Host, ExactHost: s.ExactHost, Method: s.Method, Path: s.Path, Argument: s.Argument, PathSyntax: 2, Reason: "Application note", CreatedAt: time.Now(), NoExpiry: true}
				c := config.Default()
				c.Exceptions = []config.Exception{x}
				if err := c.Validate(); err != nil {
					t.Fatal(err)
				}
				if !x.ExactHost || x.MatchesScope("alias.example", e.Host, e.Method, e.Path) || x.MatchesScope(e.Host, e.RouteID, e.Method, "/api/admin/view/12") || fieldscope.Matches(x.Argument, base+"8.other") {
					t.Fatalf("broader than observed: %+v", x)
				}
				if !x.MatchesScope(e.Host, e.RouteID, e.Method, e.Path) {
					t.Fatal("source not covered")
				}
				for _, f := range tc.fields {
					if fieldscope.Matches(x.Argument, base+f) {
						covered[f] = true
					}
				}
			}
			if len(covered) != len(tc.fields) {
				t.Fatal(covered)
			}
		})
	}
	ev.Matches = append(ev.Matches, engine.Match{RuleID: 911100}, engine.Match{RuleID: 920350}, engine.Match{RuleID: 949110})
	if n := len(events.Suggest(ev)); n != 3 {
		t.Fatal(n)
	}
	ev.Matches = ev.Matches[:1]
	ev.Path = "/api/420/view/12"
	got := events.Suggest(ev)
	if len(got) != 1 || got[0].Path != ev.Path || events.WidenOptions(ev, []events.Event{ev})[0].WidenPath != "" {
		t.Fatal(got)
	}
	ev.Path = "/literal/*"
	if got := events.Suggest(ev); len(got) != 0 {
		t.Fatal("literal wildcard widened", got)
	}
}
