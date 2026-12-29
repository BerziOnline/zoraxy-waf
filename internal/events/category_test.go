package events

import (
	"testing"

	"zoraxy-waf-plugin/internal/engine"
)

func TestCategory(t *testing.T) {
	for id, want := range map[int]string{942100: "SQL injection", 941100: "Cross-site scripting (XSS)", 932130: "Command injection (RCE)",
		930120: "File inclusion (LFI)", 913100: "Scanner / bot", 911100: "Method not allowed", 901100: "", 920350: "Protocol violation", 949110: "", 980130: "", 0: "", 12345: "Other rule"} {
		if got := Category(id); got != want {
			t.Errorf("Category(%d) = %q, want %q", id, got, want)
		}
	}
	ev := Event{Action: ActionBlocked, Matches: []engine.Match{{RuleID: 949110}, {RuleID: 942100}, {RuleID: 941100}}}
	if got := ev.Category(); got != "SQL injection" {
		t.Fatalf("first detection rule wins, got %q", got)
	}
	if got := (Event{Action: ActionError}).Category(); got != "Inspection error" {
		t.Fatal(got)
	}
	if got := (Event{Action: ActionWouldBlock, Matches: []engine.Match{{RuleID: 0, Message: "crowdsec"}}}).Category(); got != "Engine rule" {
		t.Fatal(got)
	}
	if got := (Event{Action: ActionWouldBlock}).Category(); got != "Unknown" {
		t.Fatal(got)
	}
	pause := Event{Action: ActionBlocked, Status: 408, InspectionLimit: "body_wait"}
	if got := pause.Category(); got != "Connection broke off" {
		t.Fatal(got)
	}
	// Rankings kept from before still say "Unknown": their link finds the events.
	if !(Filter{Category: "Unknown"}).Matches(pause) || !(Filter{Category: "Connection broke off"}).Matches(pause) || (Filter{Category: "Unknown"}).Matches(ev) {
		t.Fatal("category filter")
	}
}

func TestLimitOnly(t *testing.T) {
	sqli := []engine.Match{{RuleID: 942100}}
	for name, x := range map[string]struct {
		ev   Event
		want bool
	}{
		"attack":                       {Event{Action: ActionBlocked, Status: 403, Matches: sqli}, false},
		"attack in a cut body":         {Event{Action: ActionBlocked, Status: 403, InspectionLimit: "body", Matches: sqli}, false},
		"attack found late":            {Event{Action: ActionBlocked, Status: 403, InspectionLimit: "time", Coverage: "unknown", Matches: sqli}, false},
		"attack over the field limit":  {Event{Action: ActionBlocked, Status: 403, InspectionLimit: "fields", Matches: append([]engine.Match{{RuleID: 200005}}, sqli...)}, false},
		"attack in a refused body":     {Event{Action: ActionBlocked, Status: 413, InspectionLimit: "body", Matches: sqli}, false},
		"too large":                    {Event{Action: ActionBlocked, Status: 413, InspectionLimit: "body"}, true},
		"broke off, harmless rule hit": {Event{Action: ActionBlocked, Status: 408, InspectionLimit: "body_wait", Matches: []engine.Match{{RuleID: 920350}}}, true},
		"too many fields":              {Event{Action: ActionBlocked, Status: 400, InspectionLimit: "fields", Matches: []engine.Match{{RuleID: 200005}}}, true},
		"busy":                         {Event{Action: ActionWouldBlock, Status: 429, InspectionLimit: "client_share", NotInspected: true}, true},
	} {
		if got := x.ev.LimitOnly(); got != x.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
