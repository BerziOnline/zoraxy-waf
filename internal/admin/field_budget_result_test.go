package admin

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
)

func TestBudgetResultAndOpenReport(t *testing.T) {
	s, h := setup(t)
	s.History().RecordFieldCost(1000, 340)
	ev := events.Event{ID: "cut", Time: time.Now(), Host: "app.example", Method: "POST", Path: "/bulk", BodyFields: 6395, FieldLimit: 1000, ContentClass: "structured", BodyCut: true, CountsIncomplete: true, BodyLimitBytes: 65536, InspectionLimit: "fields", Action: "oversize", LimitAction: "allowed_partial"}
	s.Events().Add(ev)
	w := call(h, "GET", "/ui/api/events?host=app.example", "", "trusted", "")
	var rows []struct {
		LimitText string `json:"limit_text"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatal(len(rows))
	}
	text := rows[0].LimitText
	if !strings.HasPrefix(text, "at least 6395 body fields, first 1000 checked;") || strings.Contains(text, "WAF →") || strings.Contains(text, "split") || strings.Contains(text, "KiB") {
		t.Error(text)
	}
	hasBudget := func() bool {
		for _, it := range buildReport(s, "7d", time.Now(), time.UTC).Todo {
			if it.ID == "field-budget" {
				return true
			}
		}
		return false
	}
	if hasBudget() {
		t.Error("inspection off must not add a budget to-do")
	}
	if _, err := s.Apply(func(c *config.Config) error { c.Mode = config.ModeBlock; c.BodyTimeoutMS = 2500; return nil }); err != nil {
		t.Fatal(err)
	}
	if !hasBudget() {
		t.Error("open budget missing")
	}
	report := buildReport(s, "7d", time.Now(), time.UTC).markdown()
	if !strings.Contains(report, "at least 6395 body fields") {
		t.Error(report)
	}
	if _, err := s.Apply(func(c *config.Config) error {
		c.PathBudgets = []config.PathBudget{{ID: "b", Host: ev.Host, Method: ev.Method, Path: ev.Path, URLMaxFields: 4000, BodyMaxFields: 4000, CreatedAt: s.Now()}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if hasBudget() {
		t.Error("already covered budget must not add a to-do")
	}
}
