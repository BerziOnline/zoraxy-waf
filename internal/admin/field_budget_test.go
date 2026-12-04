package admin

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
)

func TestFieldBudgetStateAndReport(t *testing.T) {
	s, h := setup(t)
	w := call(h, "GET", "/ui/api/state", "", "trusted", "")
	if !strings.Contains(w.Body.String(), `"field_cost":{"ms_per_field":0.5,"samples":0,"source":"estimate"}`) {
		t.Fatal(w.Body.String())
	}
	if _, err := s.Apply(func(c *config.Config) error { c.Mode = config.ModeBlock; c.BodyTimeoutMS = 2500; return nil }); err != nil {
		t.Fatal(err)
	}
	s.History().RecordFieldCost(1000, 340)
	for _, n := range []int{1027, 1387, 1411, 1375, 1303, 6395} {
		s.Events().Add(events.Event{ID: events.NewID(), Time: time.Now(), Host: "reports.example", Method: "POST", Path: "/api/ingest/customer-a/datensatz", BodyFields: n, BodyLimitBytes: 65536, ContentClass: "structured", InspectionLimit: "fields", Partial: "fields", BodyCut: n == 6395, CountsIncomplete: n == 6395, Action: "oversize", LimitAction: "allowed_partial"})
	}
	w = call(h, "GET", "/ui/api/events?host=reports.example", "", "trusted", "")
	if !strings.Contains(w.Body.String(), "≈ 680 ms") || !strings.Contains(w.Body.String(), `"field_budget"`) {
		t.Errorf("event row lacks measured occurrence advice: %s", w.Body)
	}
	text := buildReport(s, "7d", time.Now(), time.UTC).markdown()
	for _, want := range []string{"Check up to 2000 fields here", "≈ 680 ms", "at least 6395 body fields", "Only the first 64 KiB", "parts of at most 2000 fields"} {
		if !strings.Contains(text, want) {
			t.Errorf("report missing %q: %s", want, text)
		}
	}
}
func TestFieldBudgetSaveUsesCSRFAndRevision(t *testing.T) {
	s, h := setup(t)
	c := s.Current()
	c.Mode = config.ModeBlock
	c.PathBudgets = []config.PathBudget{{ID: "budget", Host: "app.example", Method: "POST", Path: "/exact", URLMaxFields: 2000, BodyMaxFields: 2000, CreatedAt: time.Now()}}
	b, _ := json.Marshal(c)
	if w := call(h, "PUT", "/ui/api/config", string(b), "trusted", ""); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call(h, "PUT", "/ui/api/config", string(b), "trusted", "trusted"); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if w := call(h, "PUT", "/ui/api/config", string(b), "trusted", "trusted"); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	if len(s.Current().PathBudgets) != 1 || !s.Current().PathBudgets[0].Expiry().IsZero() {
		t.Fatal(s.Current().PathBudgets)
	}
}
