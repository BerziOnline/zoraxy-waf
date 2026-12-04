package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestLimitReportsRestartAndFullQueue(t *testing.T) {
	n, now, got := limitFixture(t)
	file := filepath.Join(t.TempDir(), "alerts.json")
	n.Remember(file)
	for i := 0; i < maxQueuedAlerts; i++ {
		n.queue.Entries = append(n.queue.Entries, &queuedAlert{Alert: Alert{Key: fmt.Sprintf("occupied-%d", i)}, Targets: map[string]string{"v1:" + fmt.Sprintf("%064d", i): deliveryPending}, Until: now.Add(time.Hour)})
	}
	for i := 0; i < 500; i++ {
		n.RecordLimit(limitEvent("/bulk"))
	}
	limitTick(n)
	if len(*got) != 0 || n.LimitReportStats().Pending != 500 {
		t.Fatal("full queue lost counts")
	}
	n2 := New("fixture", func() time.Time { return *now })
	n2.Remember(file)
	n2.settings = n.settings
	n2.queue.Entries = nil
	limitTick(n2)
	*now = now.Add(15 * time.Minute)
	limitTick(n2)
	if reported(*got) != 500 {
		t.Fatalf("restart lost counts %d", reported(*got))
	}
}
func TestLimitReportsPerAddressRetriesAndMinuteBudget(t *testing.T) {
	var mu sync.Mutex
	count := 0
	n, s := outlierFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { mu.Lock(); count++; mu.Unlock() }))
	now := time.Date(2026, 11, 15, 8, 0, 0, 0, time.UTC)
	n.now = func() time.Time { return now }
	s.LimitBlockDelivery = "every_block"
	s.Sinks = append(s.Sinks, Sink{ID: "second", Format: "json", URL: s.Sinks[0].URL + "/second"})
	n.Apply(s)
	for i := 0; i < 250; i++ {
		n.RecordLimit(limitEvent("/bulk"))
		limitTick(n)
	}
	mu.Lock()
	sent := count
	mu.Unlock()
	if sent > maxAlertTargetsPerTick {
		t.Fatalf("target/minute cap bypass: %d", sent)
	}
	now = now.Add(time.Minute)
	limitTick(n)
	mu.Lock()
	sent = count
	mu.Unlock()
	if sent != 400 {
		t.Fatalf("unattempted destinations did not resume %d", sent)
	}
}
func TestLimitReportsPersistWithoutDeliveryOnClose(t *testing.T) {
	n, _, _ := limitFixture(t)
	file := filepath.Join(t.TempDir(), "state.json")
	n.Remember(file)
	n.RecordLimit(limitEvent("/bulk"))
	if err := n.FlushLimitReports(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var state alertJournal
	if err = json.Unmarshal(b, &state); err != nil {
		t.Fatal(err)
	}
	if state.Limits.Recorded != 1 {
		t.Fatal("flush lost count")
	}
}
func TestLimitReportsNoExpiryOrDisableLoss(t *testing.T) {
	n, s := outlierFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	now := time.Date(2026, 11, 15, 8, 0, 0, 0, time.UTC)
	n.now = func() time.Time { return now }
	n.RecordLimit(limitEvent("/bulk"))
	limitTick(n)
	s.Enabled = false
	n.Apply(s)
	if n.queue.Entries[0].complete() {
		t.Fatal("disabled cancelled mandatory limit report")
	}
	now = now.Add(48 * time.Hour)
	n.Tick(context.Background(), Probe{EngineOK: true})
	if len(n.queue.Entries) != 1 {
		t.Fatal("expired mandatory limit report")
	}
}
