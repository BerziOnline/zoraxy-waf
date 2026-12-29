package admin

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/events"
)

// Client pauses send no single notice; the report lists them, with the
// clients, so the admin still sees who keeps breaking off. They are no attack.
func TestReportListsClientPauses(t *testing.T) {
	s, _ := setup(t)
	now := time.Now()
	add := func(host, ip string, n int) {
		for i := 0; i < n; i++ {
			s.Events().Add(events.Event{ID: fmt.Sprintf("%s-%s-%d", host, ip, i), Time: now.Add(-time.Minute), Host: host, Method: "POST", Path: "/api/v4/client_perf", Action: events.ActionBlocked, Status: 408, InspectionLimit: "body_wait", ClientIP: ip, ClientIPChecked: true, ClientIPVerified: true})
			s.History().Record(events.ActionBlocked)
		}
	}
	add("chat.example", "198.51.100.23", 4)
	add("chat.example", "192.0.2.8", 1)
	add("photos.example", "192.0.2.9", 1)
	md := buildReport(s, "7d", now, time.Local).markdown()
	for _, want := range []string{"No attacks from outside found", "| Over a size or time limit | 6 |", "- **5× connection broke off while sending** · `chat.example` · `POST /api/v4/client_perf` · from `198.51.100.23`, `192.0.2.8` · last ", "- **1× connection broke off while sending** · `photos.example` · `POST /api/v4/client_perf` · from `192.0.2.9` · last "} {
		if !strings.Contains(md, want) {
			t.Errorf("want %q in\n%s", want, md)
		}
	}
	if strings.Contains(buildReport(s, "7d", now.AddDate(0, 0, 14), time.Local).markdown(), "broke off") {
		t.Error("pauses outside the period must not be listed")
	}
}
