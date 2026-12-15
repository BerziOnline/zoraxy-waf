package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
)

func TestUnknownClassStillStoresBothEffectivePolicies(t *testing.T) {
	c := config.Default()
	var ev events.Event
	stampLimits(&ev, c.Effective("app.example", ""), limitInput{ContentClass: "unknown", Incomplete: true}, "unknown")
	b, _ := json.Marshal(ev)
	var got map[string]any
	json.Unmarshal(b, &got)
	if got["structured_oversize"] != "reject" || got["upload_oversize"] != "reject" {
		t.Fatalf("decision-time policies missing: %s", b)
	}
}

func TestUploadRejectHoldsWithLegacyStructuredPolicy(t *testing.T) {
	s, _ := learningService(t, 7)
	if _, err := s.Apply(func(c *config.Config) error {
		c.StructuredOversize = "legacy"
		c.UploadOversize = "reject"
		c.MaxBodyKB = 1
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	callSniff(t, s, payload("POST", "/upload", strings.Repeat("a", 2048), withCType("application/octet-stream"), withHost("app.example", "")))
	st := status(t, s, "app.example")
	if st.Open != 1 || len(st.Findings) != 2 || st.Findings[1].LimitKind != "body" || !st.Findings[0].HasRule(920420) {
		t.Fatalf("explicit upload rejection must hold and retain its independent CRS finding: %+v", st)
	}
}
func TestConflictingContentTypesAreConservative(t *testing.T) {
	p := payload("POST", "/upload", "{}", withCType("application/json"))
	p.Header["content-type"] = []string{"application/octet-stream"}
	for i := 0; i < 100; i++ {
		v := countLimitInput(p)
		if v.ContentClass != "upload" || !v.Incomplete {
			t.Fatalf("ambiguous Content-Type classified confidently: %+v", v)
		}
	}
	delete(p.Header, "content-type")
	p.Header["Content-Type"] = []string{"application/json", "application/octet-stream"}
	v := countLimitInput(p)
	if v.ContentClass != "upload" || !v.Incomplete {
		t.Fatalf("ambiguous repeated values: %+v", v)
	}
}
func TestRecommendationUsesCurrentBodyBudget(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.MaxBodyKB = 128 })
	s.ev.Add(events.Event{ID: events.NewID(), Time: s.Now(), Host: "app.example", Method: "POST", Path: "/bulk", Action: events.ActionOversize, InspectionLimit: "body", ObservedBodyBytes: 100000, BodyLimitBytes: 65536, ContentClass: "structured"})
	rec := s.LimitsView("app.example")["recommended"].(limitRecommendation)
	if rec.OversizeCount != 1 || len(rec.Paths) != 0 {
		t.Fatalf("historical count is real but the raised current byte limit fits: %+v", rec)
	}
}
func TestShortCaptureDoesNotResolveItsOwnFinding(t *testing.T) {
	s, ck := learningService(t, 7)
	if _, err := s.Apply(func(c *config.Config) error { c.MaxBodyKB = 2; return nil }); err != nil {
		t.Fatal(err)
	}
	// Zoraxy cut at its own (smaller) size, a whole number of KiB; a shorter,
	// uneven cut would be a client pause (TestPausedBodyLeavesNoLimitFinding).
	p := payload("POST", "/upload", strings.Repeat("a", 1024), withCType("application/octet-stream"), withHost("app.example", ""))
	p.BodyTruncated = true
	p.Header["Content-Length"] = []string{"2000"}
	callSniff(t, s, p)
	ck.Add(8 * 24 * time.Hour)
	if st := status(t, s, "app.example"); st.Open != 1 || st.Learning.State != "held" {
		t.Fatalf("capture below configured limit must stay held: %+v", st)
	}
}
func TestUncappedMultipartDoesNotClaimPartialOutlier(t *testing.T) {
	sink := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer sink.Close()
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock, func(c *config.Config) {
		c.MaxFields = 8
		c.Alerts.Enabled = true
		c.Alerts.Sinks = []alerts.Sink{{ID: "local", Format: "json", URL: sink.URL}}
	})
	for i := 0; i < 20; i++ {
		s.limits.Observe("app.example", "POST", "/bulk", 0, 1, 10, "structured", s.Now())
	}
	body := strings.Repeat("--b\r\nContent-Disposition: form-data; name=x\r\n\r\na\r\n", 9) + "--b--\r\n"
	p := payload("POST", "/bulk", body, withCType("multipart/form-data; boundary=b"), withHost("app.example", ""))
	s.observeLimitInput(s.Current().Effective("app.example", ""), p, countLimitInput(p), "allowed_partial")
	if v := s.notifier.FieldOutlierStats(); v.Keys != 0 {
		t.Fatalf("multipart has no field cap; do not claim a partial limit outcome: %+v", v)
	}
}
