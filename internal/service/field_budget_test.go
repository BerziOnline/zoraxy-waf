package service

import (
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

func TestFieldBudgetStoredExactEvidence(t *testing.T) {
	s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.BodyTimeoutMS = 2500 })
	for i := 0; i < 5; i++ {
		s.History().RecordFieldCost(1000, 340)
	}
	host, path := "reports.example", "/api/ingest/customer-a/datensatz"
	for _, n := range []int{1027, 1387, 1411, 1375, 1303} {
		s.Events().Add(events.Event{ID: events.NewID(), Host: host, Method: "POST", Path: path, BodyFields: n, ContentClass: "structured", InspectionLimit: "fields", BodyLimitBytes: 65536})
	}
	for _, ev := range []events.Event{{Host: "other.example", Method: "POST", Path: path}, {Host: host, Method: "GET", Path: path}, {Host: host, Method: "POST", Path: path + "/other"}} {
		ev.ID = events.NewID()
		ev.BodyFields = 9000
		s.Events().Add(ev)
	}
	v := s.FieldBudget(host, "POST", path)
	if v.N != 2000 || v.Cap != 2500 || v.Complete != 1411 {
		t.Fatal(v)
	}
	s.Events().Add(events.Event{ID: events.NewID(), Host: host, Method: "POST", Path: path, BodyFields: 6395, ContentClass: "structured", InspectionLimit: "fields", BodyCut: true, CountsIncomplete: true, BodyLimitBytes: 65536})
	v = s.FieldBudget(host, "POST", path)
	if v.N != 2000 || !strings.Contains(v.ByteWarning, "64 KiB") || !strings.Contains(v.Warning, "at least 6395 fields, ≈ 2.2 s or more") {
		t.Fatal(v)
	}
	text := s.fieldBudgetNotice(alerts.LimitRow{Host: host, Method: "POST", Path: path, ExactPath: path, Reason: "body_fields", Counted: 6395, TimeoutMS: 2500})
	if !strings.Contains(text, "'Check up to 2000 fields here' (≈ 680 ms)") || !strings.Contains(text, "at least 6395") {
		t.Fatal(text)
	}
	if _, err := s.Apply(func(c *config.Config) error {
		c.PathBudgets = []config.PathBudget{{ID: "b", Host: host, Method: "POST", Path: path, URLMaxFields: 4000, BodyMaxFields: 4000, CreatedAt: s.Now()}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if v = s.FieldBudget(host, "POST", path); v.Existing != 4000 || v.N != 2000 {
		t.Fatal(v)
	}
}
func TestFieldCostRealStructuredRequestHook(t *testing.T) {
	s := newSvc(t, Options{})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.BodyTimeoutMS = 2500; c.FieldOverflow = config.FieldOverflowPrefix })
	// Under -race on a busy machine the real inspection can exceed the
	// deadline. An inspection that did not complete must not record a sample,
	// so compare samples with completed inspections instead of assuming speed.
	completed := 0
	for i := 0; i < 3 && completed == 0; i++ {
		before := s.Stats().Allowed
		callInspect(t, s, payload("POST", "/bulk", manyFields(249), withCType("application/json")))
		if s.Stats().Allowed > before {
			completed++
		}
		if c := s.History().FieldCost(); c.Samples != completed {
			t.Fatalf("samples %d for %d completed inspections: %+v", c.Samples, completed, c)
		}
	}
	if completed == 0 {
		t.Skip("no eligible inspection finished within the deadline on this machine")
	}
	if c := s.History().FieldCost(); c.Source != "measured" || c.MSPerField <= 0 {
		t.Fatal(c)
	}
	callInspect(t, s, payload("POST", "/small", manyFields(9), withCType("application/json")))
	callInspect(t, s, payload("POST", "/cut", manyFields(249), withCType("application/json"), truncated()))
	if c := s.History().FieldCost(); c.Samples != 1 {
		t.Fatal(c)
	}
}
