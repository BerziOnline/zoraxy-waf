package service

import (
	"testing"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/learning"
)

func TestGenericOldFindingDraftAndSavedLiteral(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	key := learning.FindingKey("POST", "/blocks")
	finding := &learning.Finding{Method: "POST", Path: "/blocks", WithLogin: 1, Rules: []learning.Rule{{ID: 932370, Argument: "json.0.title"}}}
	host := &learning.Host{Since: s.Now(), Findings: map[string]*learning.Finding{key: finding}}
	s.Learning().Restore(map[string]*learning.Host{"mm.example": host}, true)
	if err := s.Learning().Flush(); err != nil {
		t.Fatal(err)
	}
	rows, _ := s.HostStatuses(0)
	found := false
	for _, h := range rows {
		for _, f := range h.Findings {
			if f.Key == key {
				found = true
				if f.Rules[0].Argument != "json.0.title" || f.ExceptionArguments[0] != "json.*.title" {
					t.Fatalf("old finding/draft %+v", f)
				}
			}
		}
	}
	if !found {
		t.Fatal("finding missing")
	}
	if s.Learning().Snapshot()["mm.example"].Findings[key].Rules[0].Argument != "json.0.title" {
		t.Fatal("stored finding changed")
	}
	f := &learning.Finding{Method: "POST", Path: "/blocks"}
	ex := config.Exception{Host: "mm.example", Method: "POST", Path: "/blocks", RuleID: 932370, Argument: "json.*.title"}
	for _, a := range []string{"json.0.title", "json.1.title", "json.*.title"} {
		if !exceptionCovers(ex, "mm.example", f, learning.Rule{ID: 932370, Argument: a}) {
			t.Fatal("generic finding not covered", a)
		}
	}
	ex.Argument = "json.0.title"
	if exceptionCovers(ex, "mm.example", f, learning.Rule{ID: 932370, Argument: "json.*.title"}) {
		t.Fatal("old literal covers every list position")
	}
}
