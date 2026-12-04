package admin

import (
	"strings"
	"testing"
	"time"
)

func TestReportDoesNotTurnPartialHistoryIntoFullPeriodAssurance(t *testing.T) {
	s, _ := setup(t)
	s.History().Record("allowed")
	r := buildReport(s, "7d", s.Now(), time.UTC)
	if !strings.Contains(r.Status, "recorded requests") {
		t.Fatalf("must qualify reassurance by actual records: %s", r.Status)
	}
	if !r.CountsIncomplete {
		t.Fatal("fresh decision counters cannot cover the whole seven-day report")
	}
	if r.CountsSince.IsZero() {
		t.Fatal("must show when decision counters began")
	}
}
