package admin

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/events"
)

// Client pauses send no single notice; the report lists them, with the
// clients, so the admin still sees who keeps breaking off.
func TestReportListsClientPauses(t *testing.T) {
	s, _ := setup(t)
	now := time.Now()
	add := func(host, ip string, n int) {
		for i := 0; i < n; i++ {
			s.Events().Add(events.Event{ID: fmt.Sprintf("%s-%s-%d", host, ip, i), Time: now.Add(-time.Hour), Host: host, Method: "POST", Path: "/api/v4/client_perf", Action: events.ActionBlocked, Status: 408, InspectionLimit: "body_wait", ClientIP: ip, ClientIPChecked: true, ClientIPVerified: true})
		}
	}
	add("chat.example", "198.51.100.23", 4)
	add("chat.example", "192.0.2.8", 1)
	add("photos.example", "192.0.2.9", 1)
	var note string
	for _, it := range buildReport(s, "7d", now, time.UTC).Notes {
		if it.ID == "client-pauses" {
			note = it.Label
		}
	}
	for _, want := range []string{"6 requests", "stopped sending", "chat.example 5", "photos.example 1", "198.51.100.23 (4)", "192.0.2.8 (1)", "192.0.2.9 (1)", "nothing to do"} {
		if !strings.Contains(note, want) {
			t.Errorf("want %q in %q", want, note)
		}
	}
	if strings.Contains(buildReport(s, "7d", now.AddDate(0, 0, 14), time.UTC).markdown(), "stopped sending") {
		t.Error("pauses outside the period must not be listed")
	}
}
