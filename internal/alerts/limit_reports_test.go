package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func limitFixture(t *testing.T) (*Notifier, *time.Time, *[]Alert) {
	t.Helper()
	got := []Alert{}
	n, _ := outlierFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a Alert
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
			t.Error(err)
		}
		got = append(got, a)
	}))
	now := time.Date(2026, 11, 15, 8, 0, 0, 0, time.UTC)
	n.now = func() time.Time { return now }
	return n, &now, &got
}
func limitEvent(path string) LimitEvent {
	return LimitEvent{Host: "app.example", Method: "POST", Path: path, Reason: "body_fields", Action: "blocked", ClientIP: "192.0.2.1", Counted: 1001, Limit: 1000, Policy: "block_notify"}
}
func limitTick(n *Notifier) { n.Tick(context.Background(), Probe{EngineOK: true}) }
func reported(got []Alert) uint64 {
	var total uint64
	for _, a := range got {
		if a.LimitReport != nil {
			total += a.LimitReport.Count
		}
	}
	return total
}
func TestLimitReportsFirstFollowupExact(t *testing.T) {
	n, now, got := limitFixture(t)
	n.RecordLimit(limitEvent("/api/123"))
	limitTick(n)
	if reported(*got) != 1 {
		t.Fatalf("first next tick: %+v", *got)
	}
	for i := 0; i < 7; i++ {
		e := limitEvent("/api/456")
		e.ClientIP = fmt.Sprintf("192.0.2.%d", i%3+1)
		n.RecordLimit(e)
	}
	*now = now.Add(14 * time.Minute)
	limitTick(n)
	if reported(*got) != 1 {
		t.Fatal("early summary")
	}
	*now = now.Add(time.Minute)
	limitTick(n)
	if reported(*got) != 8 {
		t.Fatalf("lost repeats: %+v", *got)
	}
	if len(*got) != 2 || (*got)[1].LimitReport.Rows[0].DistinctIPs != 3 {
		t.Fatalf("summary details: %+v", *got)
	}
	limitTick(n)
	if reported(*got) != 8 {
		t.Fatal("double counted")
	}
}
func TestLimitReportsOverflowTotals(t *testing.T) {
	n, now, got := limitFixture(t)
	for i := 0; i < 1000; i++ {
		n.RecordLimit(limitEvent(fmt.Sprintf("/path-%d", i)))
	}
	limitTick(n)
	*now = now.Add(15 * time.Minute)
	limitTick(n)
	if reported(*got) != 1000 {
		t.Fatalf("reported=%d want 1000", reported(*got))
	}
	var other uint64
	for _, a := range *got {
		if a.LimitReport == nil {
			continue
		}
		r := a.LimitReport
		sum := r.Other
		other += r.Other
		for _, row := range r.Rows {
			sum += row.Count
		}
		if sum != r.Count {
			t.Fatalf("rows %d total %d", sum, r.Count)
		}
	}
	if other == 0 {
		t.Fatal("missing exact other paths counter")
	}
	if len(n.queue.Limits.Keys) > maxLimitReportKeys {
		t.Fatal("unbounded keys")
	}
}
func TestLimitReportsEveryBlockCap(t *testing.T) {
	n, now, got := limitFixture(t)
	s := n.settings
	s.LimitBlockDelivery = "every_block"
	n.Apply(s)
	for i := 0; i < 1000; i++ {
		n.RecordLimit(limitEvent("/bulk"))
		limitTick(n)
	}
	if len(*got) > maxAlertTargetsPerTick {
		t.Fatalf("mail flood: %d", len(*got))
	}
	*now = now.Add(15 * time.Minute)
	limitTick(n)
	if reported(*got) != 1000 {
		t.Fatalf("cap lost counts %d", reported(*got))
	}
}
func TestLimitReportsMergedNoteAndPartial(t *testing.T) {
	n, _, got := limitFixture(t)
	e := limitEvent("/bulk")
	e.Unusual = true
	n.RecordLimit(e)
	limitTick(n)
	if len(*got) != 1 || !strings.Contains((*got)[0].Message, "Unusual field count") {
		t.Fatalf("merged note %+v", *got)
	}
	e.Action = "allowed_partial"
	n.RecordLimit(e)
	limitTick(n)
	if len(*got) != 2 || (*got)[1].Severity != "info" {
		t.Fatal("partial severity")
	}
}
func TestLimitReportsDisabledRetainsCounts(t *testing.T) {
	n, now, got := limitFixture(t)
	s := n.settings
	s.Enabled = false
	n.Apply(s)
	n.RecordLimit(limitEvent("/bulk"))
	limitTick(n)
	if len(*got) != 0 || n.LimitReportStats().Recorded != 1 {
		t.Fatal("disabled must retain")
	}
	s.Enabled = true
	n.Apply(s)
	*now = now.Add(time.Minute)
	limitTick(n)
	if reported(*got) != 1 {
		t.Fatal("enable lost pending count")
	}
}
func TestLimitReportWarning(t *testing.T) {
	s := Defaults()
	if s.LimitReportWarning() != "Limit blocks cannot be reported: no e-mail address or webhook configured." {
		t.Fatal(s.LimitReportWarning())
	}
	s.Sinks = []Sink{{ID: "x", Format: "json", URL: "http://127.0.0.1"}}
	if !strings.Contains(s.LimitReportWarning(), "disabled") {
		t.Fatal("no disabled warning")
	}
	s.Enabled = true
	if s.LimitReportWarning() != "" {
		t.Fatal(s.LimitReportWarning())
	}
}
func TestLimitReportsLargestEnvelope(t *testing.T) {
	n, now, got := limitFixture(t)
	n.source = strings.Repeat("s", 253)
	for i := 0; i < maxLimitReportKeys; i++ {
		e := limitEvent("/" + strings.Repeat("long", 240) + fmt.Sprint(i))
		e.Host = fmt.Sprintf("h%d.", i) + strings.Repeat("a", 230) + ".example"
		n.RecordLimit(e)
		n.RecordLimit(e)
	}
	limitTick(n)
	*now = now.Add(15 * time.Minute)
	limitTick(n)
	if reported(*got) != uint64(2*maxLimitReportKeys) {
		t.Fatal("size trimming lost counts")
	}
	for _, a := range *got {
		b, _ := json.Marshal(a)
		if len(b) > maxAlertBytes {
			t.Fatalf("envelope=%d", len(b))
		}
	}
}
