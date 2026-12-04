package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

func TestBudgetCacheInvalidatesFilesConfigAndCost(t *testing.T) {
	s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
	s.Events().Close()
	path := filepath.Join(s.DataDir(), "events.jsonl")
	ev := events.Event{ID: "one", Host: "app.example", Method: "POST", Path: "/bulk", ContentClass: "structured", InspectionLimit: "fields", BodyFields: 1411}
	write := func() {
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path+".next", append(b, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.Rename(path+".next", path); err != nil {
			t.Fatal(err)
		}
	}
	write()
	first := s.budgetEvidenceSnapshot()
	if second := s.budgetEvidenceSnapshot(); first != second {
		t.Fatal("unchanged evidence was rebuilt")
	}
	ev.BodyFields = 6395
	ev.CountsIncomplete = true
	write()
	v := s.FieldBudget("app.example", "POST", "/bulk")
	if v.Max != 6395 || !v.MaxCut || v.ByteWarning != "" {
		t.Fatal(v)
	}
	s.History().RecordFieldCost(1000, 1000)
	v = s.FieldBudget("app.example", "POST", "/bulk")
	if v.Cost.MSPerField != 1 {
		t.Fatal("cost was cached", v)
	}
	if _, err := s.Apply(func(c *config.Config) error {
		c.PathBudgets = []config.PathBudget{{ID: "larger", Host: ev.Host, Method: ev.Method, Path: ev.Path, URLMaxFields: 4000, BodyMaxFields: 4000, CreatedAt: s.Now()}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if v = s.FieldBudget(ev.Host, ev.Method, ev.Path); v.Existing != 4000 {
		t.Fatal("config was cached", v)
	}
	if len(s.FieldBudgetsForEvents(nil)) != 0 {
		t.Fatal("empty list generated unrelated suggestions")
	}
	if got := s.FieldBudgetsForEvents([]events.Event{ev, ev}); len(got) != 1 {
		t.Fatal(len(got))
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if v = s.FieldBudget(ev.Host, ev.Method, ev.Path); v.Max != 0 {
		t.Fatal("deleted event file retained stale evidence", v)
	}
}
