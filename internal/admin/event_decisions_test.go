package admin

import (
	"encoding/json"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

func TestStoredDecisionEvidence(t *testing.T) {
	s, h := setup(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := events.Event{ID: "a", Time: start, Host: "forms.example", RouteID: "*.example", Method: "POST", Path: "/api/import/northwind/batch", Action: "blocked", Matches: []engine.Match{{RuleID: 933210, Targets: []string{"ARGS:json.payload.groups.rows.3.value"}}}}
	s.Events().Add(a)
	b := a
	b.ID = "b"
	b.Path = "/api/import/litwareinc/batch"
	s.Events().Add(b)
	c := a
	c.ID = "c"
	c.Matches = append(c.Matches, engine.Match{RuleID: 942100, Targets: []string{"ARGS:query"}})
	s.Events().Add(c)
	get := func(path string, out any) {
		t.Helper()
		w := call(h, "GET", "/ui/api/"+path, "", "trusted", "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), out) != nil {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	var groups []struct{ Count int }
	get("event-groups", &groups)
	if len(groups) != 3 {
		t.Fatal(groups)
	}
	var parts []struct {
		Host, Path, Description string
		WidenPath               string `json:"widen_path"`
		WidenHost               string `json:"widen_host"`
	}
	get("events/a/suggestions", &parts)
	if len(parts) != 1 || parts[0].Path != a.Path || parts[0].WidenPath != "/api/import/*/batch" || parts[0].Host != a.Host || parts[0].WidenHost != a.RouteID || parts[0].Description != "Field “value” in every entry of the list “rows” (inside payload › groups, JSON data)" {
		t.Fatal(parts)
	}
	before := s.Current().Revision
	w := call(h, "POST", "/ui/api/exceptions/preview", `{"parts":[{"rule_id":933210,"host":"forms.example","method":"POST","path":"/api/import/northwind/batch","argument":"json.payload.groups.rows.*.value","exact_host":true,"path_syntax":2}]}`, "trusted", "trusted")
	var preview struct {
		Pass  int `json:"would_pass"`
		Stay  int `json:"still_blocked"`
		Since time.Time
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &preview) != nil || preview.Pass != 1 || preview.Stay != 1 || !preview.Since.Equal(start) || s.Current().Revision != before {
		t.Fatal(w.Code, w.Body)
	}
}
