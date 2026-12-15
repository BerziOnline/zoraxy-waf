package alerts

import (
	"context"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/fieldbudget"
)

func TestBudgetNoticesKeepCountsAndBothOutcomes(t *testing.T) {
	e := fieldbudget.Evidence{Max: 6400, MaxCut: true, Complete: 1450, ByteLimit: 65536}
	v := fieldbudget.Suggest(fieldbudget.Cost{MSPerField: 0.375, Source: "measured", Samples: 5}, 2500, 1000, 10000, e)
	for _, action := range []string{"allowed_partial", "blocked"} {
		var row LimitRow
		now := time.Now()
		for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.1"} {
			addLimitRow(&row, LimitEvent{Host: "reports.example", Method: "POST", Path: "/api", ExactPath: "/api", Reason: "body_fields", Action: action, ClientIP: ip, Counted: 6400, Limit: 1000}, now)
		}
		row.BudgetNotice = v.Notice()
		a := reportAlert(limitKind(action), []LimitRow{row}, 0, now, now)
		if a.LimitReport.Count != 3 || a.LimitReport.Rows[0].DistinctIPs != 2 {
			t.Fatal(a)
		}
		for _, text := range []string{"'Check up to 2000 fields here' (≈ 750 ms)", "parts of at most 2000 fields", "Only the first 64 KiB", "3 requests", "from 2 client IPs: `192.0.2.1`, `192.0.2.2`"} {
			if !strings.Contains(a.Message, text) {
				t.Fatal(a.Message)
			}
		}
		if !strings.Contains(a.Message, "at least 6400") || strings.Contains(a.Message, "Hosts → Path inspection budgets") {
			t.Fatal(a.Message)
		}
	}
}
func TestBudgetPreparationDoesNotHoldNotifierLock(t *testing.T) {
	n := New("test", time.Now)
	n.PrepareFieldBudgetNotice = func() func(LimitRow) string {
		if !n.mu.TryLock() {
			t.Error("budget disk preparation holds request-path lock")
		} else {
			n.mu.Unlock()
		}
		return func(LimitRow) string { return "test budget notice" }
	}
	n.Tick(context.Background(), Probe{})
}
