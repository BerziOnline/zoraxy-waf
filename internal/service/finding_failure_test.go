package service

import (
	"errors"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/engine/coraza"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/learning"
)

func TestFactsFailure(t *testing.T) {
	now := time.Now()
	f := learning.Finding{Method: "GET", Path: "/flow", FirstSeen: now, LastSeen: now, Rules: []learning.Rule{{ID: 942100}}}
	rows := []events.Event{{ClientIPChecked: true, Time: now, Method: "GET", Path: "/flow", AnomalyScore: 5, ClientIP: "::ffff:169.254.1.2", Matches: []engine.Match{{RuleID: 942100, Targets: []string{"ARGS_NAMES:state"}}}}}
	e := findingEvidenceWithFacts(f, rows, map[int]coraza.RuleFact{942100: {Family: "sqli"}}, errors.New("fixture facts failure"))
	if e.FactsAvailable || e.NameOnly || e.PlainNames || !e.UnknownFamily || e.LocalClients != 1 {
		t.Fatalf("%+v", e)
	}
	for _, ip := range []string{"169.254.1.2", "::ffff:169.254.1.2", "fe80::1", "10.0.0.2", "127.0.0.1"} {
		if !learning.IsLocal(ip) {
			t.Fatal(ip)
		}
	}
	for _, ip := range []string{"198.51.100.2", "garbage", ""} {
		if learning.IsLocal(ip) {
			t.Fatal(ip)
		}
	}
}
