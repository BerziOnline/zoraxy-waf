package service

import (
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

// A limit notice says that a limit stopped a request. An attack found in the
// checked start of a large upload was stopped by the rules: it must not be
// reported as a size problem, neither in a notice nor in the event.
func TestAttackInALargeUploadIsNoLimitNotice(t *testing.T) {
	for _, c := range []struct {
		name, policy, note string
		mode               string
		status             int
		notices            uint64
		text               string
	}{
		{"attack, large uploads allowed", config.OversizePrefix, "<script>alert(document.cookie)</script>", config.ModeBlock, 403, 0, "Blocked by a rule, not for its size; nothing reached the app."},
		{"attack while learning", config.OversizePrefix, "<script>alert(document.cookie)</script>", config.ModeLearn, 403, 0, "A rule matched, not the size limit; not blocked (learning/report mode)."},
		{"too large", config.OversizeReject, "hello", config.ModeBlock, 413, 1, "Body exceeds the host body limit; blocked; nothing reached the app."},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newSvc(t, Options{})
			setMode(t, s, c.mode, func(x *config.Config) {
				x.MaxBodyKB, x.UploadOversize, x.StructuredOversize = 48, config.OversizeReject, config.OversizeReject
				if c.policy == config.OversizeReject {
					return
				}
				now := time.Now()
				x.PathBudgets = append(x.PathBudgets, config.PathBudget{ID: "p", Host: "shop.example", Method: "POST", Path: "/gallery/add", UploadOversize: c.policy, CreatedAt: now, ExpiresAt: now.Add(1000 * time.Hour)})
			})
			body := "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + c.note + "\r\n--b\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"cat.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n"
			before := s.notifier.LimitReportStats().Recorded
			callInspect(t, s, payload("POST", "/gallery/add", body+strings.Repeat("\x00", 48<<10), truncated(), withCType("multipart/form-data; boundary=b"), func(p *wire.InspectPayload) { p.BodyIncluded = true }))
			if n := s.notifier.LimitReportStats().Recorded - before; n != c.notices {
				t.Errorf("%d limit notices, want %d", n, c.notices)
			}
			list := s.Events().List(events.Filter{Since: time.Now().Add(-time.Minute)})
			if len(list) != 1 {
				t.Fatalf("%d events stored", len(list))
			}
			if list[0].Status != c.status || list[0].LimitExplanation() != c.text {
				t.Fatalf("event: status %d, %q", list[0].Status, list[0].LimitExplanation())
			}
		})
	}
}
