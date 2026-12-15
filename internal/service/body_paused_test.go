package service

import (
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

// Zoraxy also cuts the body prefix when the client pauses while sending it:
// body_truncated with fewer bytes than its size limit, which is a whole
// number of KiB. Such a request is not too large. The WAF still rejects what
// it could not read on a rejecting host, but answers 408, names the pause and
// does not take the short cut for Zoraxy's size limit.
func TestPausedBodyIsNotTooLarge(t *testing.T) {
	for _, got := range []int{0, 5000} {
		s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
		setMode(t, s, config.ModeBlock)
		p := payload("POST", "/api/v4/client_perf", strings.Repeat("a", got), withCType("application/json"))
		p.Header["Content-Length"] = []string{"14558"}
		p.BodyIncluded, p.BodyTruncated = true, true
		code, h := postSniff(t, s, p)
		if code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "408" {
			t.Fatalf("%d bytes: want a 408 deny, got %d %v", got, code, h)
		}
		list := s.Events().List(events.Filter{})
		if len(list) != 1 {
			t.Fatalf("%d bytes: events %+v", got, list)
		}
		ev := list[0]
		if ev.InspectionLimit != "body_wait" || ev.Status != 408 || ev.ObservedBodyBytes != got || ev.Action != events.ActionBlocked {
			t.Fatalf("%d bytes: event %+v", got, ev)
		}
		if text := ev.LimitExplanation(); !strings.Contains(text, "stopped sending the body") || strings.Contains(text, "exceeds") {
			t.Fatalf("%d bytes: text %q", got, text)
		}
		if kb := s.Health().ZoraxyBodyKB; kb != 0 {
			t.Fatalf("%d bytes: a pause is not Zoraxy's size limit, noted %d KiB", got, kb)
		}
	}
}

// The size cut keeps its meaning: exactly Zoraxy's limit arrived, the body
// is longer.
func TestSizeCutStaysTooLarge(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
	setMode(t, s, config.ModeBlock)
	p := payload("POST", "/api", strings.Repeat("a", 64*1024), withCType("application/json"))
	p.Header["Content-Length"] = []string{"90000"}
	p.BodyIncluded, p.BodyTruncated = true, true
	code, h := postSniff(t, s, p)
	if code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "413" {
		t.Fatalf("want a 413 deny, got %d %v", code, h)
	}
	if ev := s.Events().List(events.Filter{})[0]; ev.InspectionLimit != "body" {
		t.Fatalf("event %+v", ev)
	}
	// A pause on a body announced larger than the limit is still too large.
	s = newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
	setMode(t, s, config.ModeBlock)
	p = payload("POST", "/api", strings.Repeat("a", 5000), withCType("application/json"))
	p.Header["Content-Length"] = []string{"200000"}
	p.BodyIncluded, p.BodyTruncated = true, true
	if code, h := postSniff(t, s, p); code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "413" {
		t.Fatalf("announced 200000 bytes: want a 413 deny, got %d %v", code, h)
	}
}

// A pause says nothing about the address: learning must not turn it into a
// "raise the body limit" decision.
func TestPausedBodyLeavesNoLimitFinding(t *testing.T) {
	s, _ := learningService(t, 7)
	p := payload("POST", "/api/v4/client_perf", "", withCType("application/json"), withHost("chat.example", ""))
	p.Header["Content-Length"] = []string{"14558"}
	p.BodyIncluded, p.BodyTruncated = true, true
	if code, _ := postSniff(t, s, p); code != wire.SniffSkip {
		t.Fatalf("learning blocked: %d", code)
	}
	if st := status(t, s, "chat.example"); st.Open != 0 {
		t.Fatalf("a client pause is no body-limit finding: %+v", st.Findings)
	}
}
