package service

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

func TestLimitPolicyUpgradeKeepsLearningFileAndDecisions(t *testing.T) {
	for _, reject := range []bool{false, true} {
		t.Run(map[bool]string{false: "prefix", true: "reject"}[reject], func(t *testing.T) {
			dir := t.TempDir()
			c := config.Default()
			c.Mode = config.ModeBlock
			c.MaxFields = 8
			c.FieldOverflow = config.FieldOverflowPrefix
			c.RejectOversize = reject
			c.MaxBodyKB = 1
			raw, _ := json.Marshal(c)
			var old map[string]any
			json.Unmarshal(raw, &old)
			for _, k := range []string{"url_field_overflow", "structured_oversize", "upload_oversize", "path_budgets"} {
				delete(old, k)
			}
			raw, _ = json.Marshal(old)
			os.WriteFile(filepath.Join(dir, "config.json"), raw, 0600)
			learning := []byte(`{"kept.example":{"since":"2026-10-01T00:00:00Z","requests":7,"findings":{"POST /kept":{"method":"POST","path":"/kept","example":"/kept","rules":[{"id":942100}],"count":7,"with_login":7,"dismissed":true,"first_seen":"2026-10-01T00:00:00Z","last_seen":"2026-10-02T00:00:00Z"}}}}`)
			os.WriteFile(filepath.Join(dir, "learning.json"), learning, 0600)
			s := newSvc(t, Options{DataDir: dir, MaintenanceEvery: -1})
			for _, kind := range []string{"url", "json", "form"} {
				if code, _ := callSniff(t, s, fieldPayload("app.example", kind, 9)); code != wire.SniffSkip {
					t.Fatal("upgrade changed prefix", kind, code)
				}
			}
			p := payload("POST", "/bulk", "x="+string(bytes.Repeat([]byte{'a'}, 2000)), withHost("app.example", ""))
			if code, _ := callSniff(t, s, p); (code == wire.SniffDeny) != reject {
				t.Fatal("upgrade reject_oversize changed", code)
			}
			s.Close()
			after, _ := os.ReadFile(filepath.Join(dir, "learning.json"))
			if !bytes.Equal(after, learning) {
				t.Fatal("upgrade rewrote existing learning evidence")
			}
		})
	}
}

func TestLimitPolicyPathResolutionAndExpiry(t *testing.T) {
	s, ck := learningService(t, 7)
	if _, err := s.Apply(func(c *config.Config) error { c.MaxFields = 8; return nil }); err != nil {
		t.Fatal(err)
	}
	p := fieldPayload("app.example", "json", 9)
	p.RequestURI = "/bulk/123"
	callSniff(t, s, p)
	if status(t, s, "app.example").Open != 1 {
		t.Fatal("missing hold")
	}
	if _, err := s.Apply(func(c *config.Config) error {
		c.PathBudgets = []config.PathBudget{{ID: "bulk", Host: "app.example", Method: "POST", Path: "/bulk/{id}", URLMaxFields: 16, BodyMaxFields: 16, CreatedAt: ck.Now()}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if status(t, s, "app.example").Open != 0 {
		t.Fatal("raised path limit did not resolve")
	}
	setMode(t, s, config.ModeBlock)
	for _, path := range []string{"/bulk/123", "/bulk/settings", "/bulk/123/more"} {
		p.RequestURI = path
		code, _ := callSniff(t, s, p)
		if (code == wire.SniffSkip) != (path == "/bulk/123") {
			t.Fatalf("scope %s=%d", path, code)
		}
	}
	if _, err := s.Apply(func(c *config.Config) error {
		c.ExpiredExceptions = config.ExpiredDisable
		c.PathBudgets = []config.PathBudget{{ID: "partial", Host: "app.example", Method: "POST", Path: "/bulk/{id}", FieldOverflow: config.FieldOverflowPrefix, CreatedAt: ck.Now()}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p.RequestURI = "/bulk/123"
	if code, _ := callSniff(t, s, p); code != wire.SniffSkip {
		t.Fatal(code)
	}
	ev := s.Events().List(events.Filter{})[0]
	if ev.Coverage != "partial" || ev.LimitAction != "allowed_partial" || ev.PathBudgetID != "partial" {
		t.Fatalf("partial metadata: %+v", ev)
	}
	ck.Add(366 * 24 * time.Hour)
	if code, _ := callSniff(t, s, p); code != wire.SniffDeny {
		t.Fatal("expired prefix remains", code)
	}
}

func TestLimitPolicyImmediateOutlierUsesPreviousSamples(t *testing.T) {
	notices := make(chan alerts.Alert, 8)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a alerts.Alert
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
			t.Error(err)
		}
		notices <- a
	}))
	defer sink.Close()
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock, func(c *config.Config) {
		c.MaxFields = 8
		c.Alerts.Enabled = true
		c.Alerts.Sinks = []alerts.Sink{{ID: "local", Format: "json", URL: sink.URL}}
		c.Alerts.BurstCount = 0
	})
	for i := 0; i < 20; i++ {
		callSniff(t, s, fieldPayload("app.example", "json", 1))
	}
	if code, _ := callSniff(t, s, fieldPayload("app.example", "json", 9)); code != wire.SniffDeny {
		t.Fatal(code)
	}
	s.AlertTick()
	select {
	case a := <-notices:
		if a.LimitReport == nil || a.LimitReport.Count != 1 || len(a.LimitReport.Rows) != 1 || !a.LimitReport.Rows[0].Unusual || a.LimitReport.Rows[0].LearnedMax != 1 || a.LimitReport.Rows[0].Action != "blocked" {
			t.Fatalf("merged outlier %+v", a)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no limit notice on next alert tick")
	}
	s.AlertTick()
	select {
	case a := <-notices:
		t.Fatalf("duplicate outlier alert: %+v", a)
	default:
	}
}
