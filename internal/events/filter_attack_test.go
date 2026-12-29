package events

import (
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/engine"
)

// The overview counts an attack under its type and its first detection rule
// (rankings); its links to the event list filter the same way, so the list
// does not show requests counted elsewhere.
func TestFilterAttackTypeAndFirstRule(t *testing.T) {
	sqli := Event{Action: ActionBlocked, Matches: []engine.Match{{RuleID: 949110}, {RuleID: 942100}, {RuleID: 941100}}}
	xss := Event{Action: ActionWouldBlock, Matches: []engine.Match{{RuleID: 941100}}}
	for _, c := range []struct {
		f    Filter
		ev   Event
		want bool
	}{
		{Filter{Category: "SQL injection"}, sqli, true},
		{Filter{Category: "SQL injection"}, xss, false},
		{Filter{Category: "Cross-site scripting (XSS)"}, sqli, false}, // counted as SQL injection
		{Filter{Category: "Cross-site scripting (XSS)"}, xss, true},
		{Filter{FirstRule: 942100}, sqli, true},
		{Filter{FirstRule: 941100}, sqli, false}, // a later rule: counted under 942100
		{Filter{FirstRule: 941100}, xss, true},
		{Filter{RuleID: 941100}, sqli, true}, // the plain rule filter still matches any rule
	} {
		if got := c.f.match(&c.ev); got != c.want {
			t.Errorf("%+v on %v: got %v", c.f, c.ev.Matches, got)
		}
	}
}

// Requests that a size limit or lacking inspection capacity stopped are stored
// as blocked or would-block, but no rule found an attack in them: the attack
// alert does not count them and Filter.Attacks leaves them out.
func TestFilterAttacksLeavesOutLimitEvents(t *testing.T) {
	attack := Event{Action: ActionBlocked, Matches: []engine.Match{{RuleID: 942100}}}
	limit := Event{Action: ActionBlocked, InspectionLimit: "body", Coverage: "partial"}
	qos := Event{Action: ActionWouldBlock, InspectionLimit: "client_share", Coverage: "unknown", Error: CapacityExhausted}
	big := Event{Action: ActionBlocked, InspectionLimit: "body", Coverage: "unknown", Error: CapacityExhausted + "; known oversized body rejected by policy"}
	share := Event{Action: ActionWouldBlock, InspectionLimit: "client_share", Coverage: "unknown", Error: "Additional rejections in the same minute: Client share exceeded: request not inspected"} // stored before NotInspected
	marked := Event{Action: ActionBlocked, Coverage: "unknown", Error: "Not started: core already passed it on", NotInspected: true}
	passed := Event{Action: ActionWouldBlock, Coverage: "unknown", InspectionLimit: "core_passed", Error: "Core passed it on before inspection finished", Matches: []engine.Match{{RuleID: 942100}}} // inspected in part: counted
	f := Filter{Attacks: true}
	for _, c := range []struct {
		ev              Event
		want, inspected bool
	}{{attack, true, true}, {limit, false, true}, {qos, false, false}, {big, false, false}, {share, false, false}, {marked, false, false}, {passed, true, true}} {
		if got := f.match(&c.ev); got != c.want {
			t.Errorf("%s %s: got %v", c.ev.Action, c.ev.InspectionLimit, got)
		}
		if c.ev.Uninspected() == c.inspected {
			t.Errorf("Uninspected() of %s %s", c.ev.Action, c.ev.InspectionLimit)
		}
	}
}

// Before ends a period exclusively at any timestamp precision; Since starts it inclusively.
func TestFilterBeforeIsExclusive(t *testing.T) {
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		t    time.Time
		want bool
	}{{at.Add(-time.Nanosecond), true}, {at, false}, {at.Add(time.Nanosecond), false}, {at.Add(-time.Hour), true}, {at.Add(-time.Hour - time.Nanosecond), false}} {
		ev := Event{Time: c.t}
		if got := (Filter{Since: at.Add(-time.Hour), Before: at}).match(&ev); got != c.want {
			t.Errorf("%s: got %v", c.t.Format(time.RFC3339Nano), got)
		}
	}
}

// An event is found by its full ID or by the first characters the event
// list shows (8).
func TestFilterIDMatchesTheListedPrefix(t *testing.T) {
	ev := Event{ID: "4f2a9c7e0b1d4e3fa5c6d7e8f9a0b1c2"}
	for id, want := range map[string]bool{"4f2a9c7e0b1d4e3fa5c6d7e8f9a0b1c2": true, "4f2a9c7e": true, "4f2a9c7f": false, "f2a9c7e0": false} {
		if got := (Filter{ID: id}).match(&ev); got != want {
			t.Errorf("%s: got %v", id, got)
		}
	}
}
