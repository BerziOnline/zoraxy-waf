package service

import (
	"context"
	"fmt"

	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/engine"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/history"
	"zoraxy-waf-plugin/internal/wire"
)

// A failed inspection must not turn a cut body into an event claiming full coverage.
func TestPartialBodyOnEngineError(t *testing.T) {
	s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) {
		return &fakeEngine{err: context.DeadlineExceeded}, nil
	}})
	legacyLimitFixture(t, s)
	setMode(t, s, config.ModeReport)
	callInspect(t, s, payload("POST", "/api", `{"a":"cut`, truncated(), withCType("application/json")))
	list := s.Events().List(events.Filter{Action: events.ActionError})
	if len(list) != 1 || list[0].Coverage != "unknown" || list[0].Partial != events.PartialBody {
		t.Fatalf("unknown inspection retains the known body gap: %+v", list)
	}
	if p := partialOf(t, s, "shop.example"); p != (history.Partial{}) {
		t.Fatalf("failed inspections belong to the error counter, not the partial counter: %+v", p)
	}
}

func manyFields(n int) string {
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `"f%d":"v",`, i)
	}
	b.WriteString(`"last":"v"}`)
	return b.String()
}

func partialOf(t *testing.T, s *Service, host string) history.Partial {
	t.Helper()
	now := s.opts.Now()
	for _, p := range s.History().PartialWindow(now.Add(-time.Hour), now.Add(time.Hour)) {
		if p.Host == host {
			return p.Partial
		}
	}
	return history.Partial{}
}

// More fields than the engine reads: a blocking host rejects the request, a
// learning host records a finding, and an exception for the path lets it pass
// and counts it as partly inspected.
func TestFieldLimit(t *testing.T) {
	ck := newClock()
	s := newSvc(t, Options{Now: ck.Now, InspectionNow: ck.Now})
	legacyLimitFixture(t, s)
	withLength := func(p *wire.InspectPayload) { p.Header["Content-Length"] = []string{fmt.Sprint(len(p.Body))} }
	big := payload("POST", "/api/import", manyFields(config.FieldLimit+200), withHost("app.example", ""), withCType("application/json"), withLogin(), withLength)
	// Another rule matching before the limit does not take over the reason: the limit rejected the request.
	noLength := payload("POST", "/api/import", manyFields(config.FieldLimit+200), withHost("app.example", ""), withCType("application/json"))
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.FieldOverflow = config.FieldOverflowBlock })
	if r := callInspect(t, s, noLength); r.result.Action != "deny" || r.result.Status != 400 || r.result.Reason != "waf-200005" {
		t.Fatalf("blocking, with a second match: %+v", r.result)
	} else if ev, _ := s.Events().Get(r.result.EventID); ev.Category() != "Too many fields" {
		t.Fatalf("category: %q", ev.Category())
	}

	setMode(t, s, config.ModeBlock)
	r := callInspect(t, s, big)
	if r.result.Action != "deny" || r.result.Status != 400 || r.result.Reason != "waf-200005" {
		t.Fatalf("blocking: %+v", r.result)
	}
	if p := partialOf(t, s, "app.example"); p != (history.Partial{}) {
		t.Fatalf("a rejected request did not reach the service: %+v", p)
	}

	setMode(t, s, config.ModeLearn)
	r = callInspect(t, s, big)
	ev, _ := s.Events().Get(r.result.EventID)
	wantCoverage := "partial"
	if ev.InspectionLimit == "time" {
		// Instrumented inspection can finish after the unchanged deadline.
		// The limit decision survives, but coverage must stay unknown.
		wantCoverage = "unknown"
	}
	if r.result.Action != "allow" || ev.Action != events.ActionWouldBlock || ev.Coverage != wantCoverage || ev.Partial != events.PartialFields {
		t.Fatalf("learning: %+v event %+v", r.result, ev)
	}
	st := status(t, s, "app.example")
	if st.Open != 1 || len(st.Findings[0].Rules) != 1 || st.Findings[0].Rules[0].ID != config.FieldLimitRuleBody || st.Findings[0].Rules[0].Argument != "" {
		t.Fatalf("the limit must be an open finding on the whole request: %+v", st.Findings)
	}
	if st.PartialH24 == nil || st.PartialH24.Fields != 1 {
		t.Fatalf("the host list must count the request as partly inspected: %+v", st.PartialH24)
	}

	if _, err := s.Apply(func(c *config.Config) error {
		c.Exceptions = append(c.Exceptions, config.Exception{ID: "limit", RuleID: config.FieldLimitRuleBody, Host: "app.example", Method: "POST", Path: "/api/import", Reason: "bulk import", CreatedAt: ck.Now(), ExpiresAt: ck.Now().Add(time.Hour)})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if status(t, s, "app.example").Open != 0 {
		t.Fatal("the exception must resolve the finding")
	}
	setMode(t, s, config.ModeBlock)
	// Under the race detector the engine needs longer for a thousand fields
	// than the longest request deadline; the engine test covers this path there.
	if !raceBuild {
		r = callInspect(t, s, big)
		ev, _ = s.Events().Get(r.result.EventID)
		if r.result.Action != "allow" || ev.Action != events.ActionOversize || ev.Partial != events.PartialFields || ev.Category() != "Too many fields" {
			t.Fatalf("with the exception the request passes, marked as partly inspected: %+v event %+v", r.result, ev)
		}
		if p := partialOf(t, s, "app.example"); p.Fields != 2 || p.Body != 0 {
			t.Fatalf("counted per host: %+v", p)
		}
		// It is also part of the overall "not fully inspected" number.
		// The learning pass (a finding) and the pass with the exception both
		// reached the service partly inspected; the blocked requests did not.
		if c := s.History().Window(ck.Now().Add(-time.Hour), ck.Now().Add(time.Hour)); c.Oversize != 1 || c.Partial != 2 || c.NotFullyInspected() != 2 {
			t.Fatalf("overall counts: %+v", c)
		}
	}
	// The exception covers its path only, and an attack within the first fields is still blocked.
	other := payload("POST", "/api/other", manyFields(config.FieldLimit+200), withHost("app.example", ""), withCType("application/json"), withLength)
	if r := callInspect(t, s, other); r.result.Action != "deny" || r.result.Status != 400 {
		t.Fatalf("another path: %+v", r.result)
	}
	attack := payload("POST", "/api/import", `{"id":"1 UNION SELECT username,password FROM users",`+manyFields(config.FieldLimit + 200)[1:], withHost("app.example", ""), withCType("application/json"), withLength)
	if r := callInspect(t, s, attack); r.result.Action != "deny" || r.result.Status != 403 {
		t.Fatalf("attack within the first fields: %+v", r.result)
	}

	// The exception for the URL rule lifts the limit of the body too and resolves its finding.
	setMode(t, s, config.ModeLearn)
	callInspect(t, s, payload("POST", "/api/bulk", manyFields(config.FieldLimit+200), withHost("app.example", ""), withCType("application/json"), withLogin(), withLength))
	if n := status(t, s, "app.example").Open; n != 1 {
		t.Fatalf("fixture: one open finding for /api/bulk, got %d", n)
	}
	if _, err := s.Apply(func(c *config.Config) error {
		c.Exceptions = append(c.Exceptions, config.Exception{ID: "url", RuleID: config.FieldLimitRuleURL, Host: "app.example", Method: "POST", Path: "/api/bulk", Reason: "bulk", CreatedAt: ck.Now(), ExpiresAt: ck.Now().Add(time.Hour)})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n := status(t, s, "app.example").Open; n != 0 {
		t.Fatalf("the exception for the URL rule must resolve the body finding: %d open", n)
	}

	// A parameter makes no sense for the limit rules.
	if _, err := s.Apply(func(c *config.Config) error {
		c.Exceptions = append(c.Exceptions, config.Exception{ID: "bad", RuleID: config.FieldLimitRuleURL, Host: "app.example", Path: "/x", Argument: "q", Reason: "x", CreatedAt: ck.Now(), ExpiresAt: ck.Now().Add(time.Hour)})
		return nil
	}); err == nil {
		t.Fatal("a field limit exception with a parameter must be refused")
	}
}

// A cut body counts by kind: a JSON or form body is a gap, an upload is expected.
func TestPartialBodyKinds(t *testing.T) {
	s := newSvc(t, Options{})
	legacyLimitFixture(t, s)
	setMode(t, s, config.ModeBlock)
	callInspect(t, s, payload("POST", "/upload", "name=report&data="+strings.Repeat("a", 500), truncated()))
	callInspect(t, s, payload("POST", "/api", `{"a":"`+strings.Repeat("a", 500), truncated(), withCType("application/json; charset=utf-8")))
	r := callInspect(t, s, payload("POST", "/files", strings.Repeat("a", 500), truncated(), withCType("multipart/form-data; boundary=XX")))
	ev, _ := s.Events().Get(r.result.EventID)
	if ev.Partial != events.PartialUpload || ev.Category() != "Body too large" {
		t.Fatalf("upload event: %+v", ev)
	}
	if p := partialOf(t, s, "shop.example"); p != (history.Partial{Body: 2, Upload: 1}) {
		t.Fatalf("kinds: %+v", p)
	}
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.RejectOversize = true })
	callInspect(t, s, payload("POST", "/api", `{"a":"`+strings.Repeat("a", 500), truncated(), withCType("application/json")))
	if p := partialOf(t, s, "shop.example"); p != (history.Partial{Body: 2, Upload: 1}) {
		t.Fatalf("a rejected body did not reach the service: %+v", p)
	}
}
