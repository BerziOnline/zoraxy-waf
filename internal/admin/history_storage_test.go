package admin

import (
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/history"
	"zoraxy-waf-plugin/internal/service"
)

func TestProtectionShowsHistoryRecoveryAndStorageFailures(t *testing.T) {
	for _, h := range []history.Summary{{StorageError: "Storage unavailable; existing file kept."}, {RecoveredFile: "history.json.unreadable-1234"}} {
		p := protection(config.Default(), service.Health{}, events.Stats{}, Summary{History: h}, nil, time.Now(), time.UTC)
		found := false
		for _, it := range p.Items {
			if it.ID == "history" {
				found = true
				if it.OK || it.Hint == "" || it.Action == "" {
					t.Fatalf("history warning must be actionable: %+v", it)
				}
				if h.RecoveredFile != "" && !strings.Contains(it.Hint, "earlier totals are not included") {
					t.Fatal("must disclose missing earlier counts")
				}
			}
		}
		if !found {
			t.Fatal("history issue silently hidden")
		}
	}
}
