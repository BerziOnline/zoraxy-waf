package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
)

// A field-limit block reaches the notice with what the admin needs to find
// and judge it: the stored event's ID (for the link), the answer the client
// got, and what the client sent (program, content type, size).
func TestLimitNoticeCarriesTheStoredEventAndRequestFacts(t *testing.T) {
	got := make(chan alerts.Alert, 4)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a alerts.Alert
		json.NewDecoder(r.Body).Decode(&a)
		got <- a
	}))
	defer receiver.Close()
	// A test clock for the inspection deadline: under -race on a busy machine
	// 1800 fields would otherwise run out of real time (as in TestFieldLimit).
	ck := newClock()
	s := newSvc(t, Options{Now: ck.Now, InspectionNow: ck.Now, MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock, func(c *config.Config) {
		c.Alerts.Enabled, c.Alerts.EngineHealth, c.Alerts.BurstCount = true, false, 0
		c.Alerts.Sinks = []alerts.Sink{{ID: "local", Format: "json", URL: receiver.URL}}
	})
	if _, err := s.SetAlertLink("http://waf.example:8000/plugin.ui/x/ui/"); err != nil {
		t.Fatal(err)
	}
	p := payload("POST", "/api/v4/client_perf", manyFields(1800), withCType("application/json"))
	if r := callInspect(t, s, p); r.result.Action != "deny" {
		t.Fatalf("not blocked: %+v", r)
	}
	s.AlertTick()
	a := <-got
	stored := s.Events().List(events.Filter{})
	if len(stored) != 1 {
		t.Fatalf("events: %+v", stored)
	}
	row := a.LimitReport.Rows[0]
	if row.EventID != stored[0].ID || row.Status != stored[0].Status || row.Status < 400 || row.ContentType != "application/json" ||
		row.BodyBytes != len(p.Body) || row.UserAgent != p.Header["User-Agent"][0] || row.App != "Firefox 130 (Linux)" {
		t.Fatalf("row %+v event %+v", row, stored[0])
	}
	if a.Link != "http://waf.example:8000/plugin.ui/x/ui/#open-event="+stored[0].ID {
		t.Fatalf("link %q", a.Link)
	}
	if host, _ := os.Hostname(); a.Instance != host {
		t.Fatalf("instance %q, host name %q", a.Instance, host)
	}
}

// The page address: learned from the page, pinned by the admin (learning
// then changes nothing), kept across a restart, and refused when unusable.
func TestAlertLinkLearnPinPersist(t *testing.T) {
	dir := t.TempDir()
	s, err := New(Options{DataDir: dir, MaintenanceEvery: -1})
	if err != nil {
		t.Fatal(err)
	}
	if l, err := s.LearnAlertLink("http://10.0.0.5:8000/plugin.ui/x/ui/"); err != nil || l.Base != "http://10.0.0.5:8000/plugin.ui/x/ui/" || l.Manual {
		t.Fatalf("learn: %+v %v", l, err)
	}
	if l, err := s.SetAlertLink("https://waf.example/plugin.ui/x/ui"); err != nil || l.Base != "https://waf.example/plugin.ui/x/ui/" || !l.Manual {
		t.Fatalf("pin: %+v %v", l, err)
	}
	if l, _ := s.LearnAlertLink("http://10.0.0.5:8000/plugin.ui/x/ui/"); l.Base != "https://waf.example/plugin.ui/x/ui/" {
		t.Fatalf("learning overrode the pinned address: %+v", l)
	}
	if _, err := s.SetAlertLink("javascript:alert(1)"); err == nil {
		t.Fatal("accepted a script address")
	}
	if info, err := os.Stat(dir + "/" + alertLinkFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", info, err)
	}
	s.Close()
	again := newSvc(t, Options{DataDir: dir, MaintenanceEvery: -1})
	if l := again.AlertLink(); l.Base != "https://waf.example/plugin.ui/x/ui/" || !l.Manual {
		t.Fatalf("after restart: %+v", l)
	}
	if l, _ := again.SetAlertLink(""); l.Base != "" || l.Manual {
		t.Fatalf("unpin: %+v", l)
	}
	if l, _ := again.LearnAlertLink("http://10.0.0.5:8000/plugin.ui/x/ui/"); l.Base != "http://10.0.0.5:8000/plugin.ui/x/ui/" {
		t.Fatalf("learning after unpin: %+v", l)
	}
}
