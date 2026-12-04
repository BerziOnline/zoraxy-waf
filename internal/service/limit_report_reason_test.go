package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
)

func TestLimitReportNonFieldReasonDoesNotInventFieldBudget(t *testing.T) {
	got := make(chan alerts.Alert, 2)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a alerts.Alert
		json.NewDecoder(r.Body).Decode(&a)
		got <- a
	}))
	defer receiver.Close()
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock, func(c *config.Config) {
		c.Alerts.Enabled = true
		c.Alerts.EngineHealth = false
		c.Alerts.BurstCount = 0
		c.Alerts.Sinks = []alerts.Sink{{ID: "local", Format: "json", URL: receiver.URL}}
	})
	e := s.Current().Effective("app.example", "")
	s.reportLimit(e, fieldPayload("app.example", "json", 9), limitInput{}, "fail_closed", "time", false)
	s.AlertTick()
	a := <-got
	row := a.LimitReport.Rows[0]
	if row.Limit != 0 || row.Policy != "fail_closed" {
		t.Fatalf("invented field budget for time failure: %+v", row)
	}
}
