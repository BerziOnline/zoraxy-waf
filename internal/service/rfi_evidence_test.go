package service

import (
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/learning"
)

func TestRFIValueSpacesEvidence(t *testing.T) {
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	f := learning.Finding{Method: "POST", Path: "/api/v4/posts", FirstSeen: now, LastSeen: now, Rules: []learning.Rule{{ID: 931120, Argument: "json.message"}}}
	yes, no := true, false
	for _, tc := range []struct {
		name   string
		values []*bool
		want   *bool
	}{
		{"all-sentences", []*bool{&yes, &yes}, &yes}, {"bare", []*bool{&yes, &no}, &no},
		{"legacy", []*bool{nil, nil}, nil}, {"partial-legacy", []*bool{&yes, nil}, nil},
		{"bare-with-legacy", []*bool{nil, &no}, &no}, {"empty", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rows []events.Event
			for _, v := range tc.values {
				rows = append(rows, events.Event{Time: now, Method: f.Method, Path: f.Path, Matches: []engine.Match{{RuleID: 931120, Targets: []string{"ARGS:json.message"}, ValueSpaces: v}}})
			}
			e := findingEvidence(f, rows)
			if (e.RFIValueSpaces == nil) != (tc.want == nil) || tc.want != nil && *e.RFIValueSpaces != *tc.want {
				t.Fatalf("wrong value shape: %+v", e)
			}
		})
	}
	// An unrelated rule's shape is never evidence about the RFI match.
	rows := []events.Event{{Time: now, Method: f.Method, Path: f.Path, Matches: []engine.Match{{RuleID: 931120}, {RuleID: 942100, ValueSpaces: &yes}}}}
	if e := findingEvidence(f, rows); e.RFIValueSpaces != nil {
		t.Fatal("borrowed another rule's shape")
	}
	for _, target := range []string{"ARGS:json.other", "ARGS_NAMES:json.message", ""} {
		rows[0].Matches = []engine.Match{{RuleID: 931120, Targets: []string{target}, ValueSpaces: &yes}}
		if e := findingEvidence(f, rows); e.RFIValueSpaces != nil {
			t.Fatal("borrowed another field's shape", target)
		}
	}
	// A bare link in ANOTHER field of the same request is that field's finding.
	rows[0].Matches = []engine.Match{{RuleID: 931120, Targets: []string{"ARGS:json.message"}, ValueSpaces: &yes}, {RuleID: 931120, Targets: []string{"ARGS:json.other"}, ValueSpaces: &no}}
	if e := findingEvidence(f, rows); e.RFIValueSpaces == nil || !*e.RFIValueSpaces {
		t.Fatal("another field's bare link changed this finding", e.RFIValueSpaces)
	}
	// A finding without 931120 never gets an RFI shape.
	other := learning.Finding{Method: f.Method, Path: f.Path, FirstSeen: now, LastSeen: now, Rules: []learning.Rule{{ID: 942100, Argument: "json.message"}}}
	rows[0].Matches = []engine.Match{{RuleID: 942100, Targets: []string{"ARGS:json.message"}}, {RuleID: 931120, Targets: []string{"ARGS:json.message"}, ValueSpaces: &no}}
	if e := findingEvidence(other, rows); e.RFIValueSpaces != nil {
		t.Fatal("non-RFI finding got an RFI shape")
	}
	f.Rules[0].Argument = "json.*.title"
	rows[0].Matches = []engine.Match{{RuleID: 931120, Targets: []string{"ARGS:json.0.title"}, ValueSpaces: &yes}}
	if e := findingEvidence(f, rows); e.RFIValueSpaces == nil || !*e.RFIValueSpaces {
		t.Fatal("generic field not correlated")
	}
}
