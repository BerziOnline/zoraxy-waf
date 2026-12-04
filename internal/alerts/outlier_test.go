package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func outlierFixture(t *testing.T, h http.Handler) (*Notifier, Settings) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	n := New("fixture", nil)
	s := Defaults()
	s.Enabled = true
	s.EngineHealth = false
	s.BurstCount = 0
	s.ExceptionExpiryDays = 0
	s.Sinks = []Sink{{ID: "fixture", Format: "json", URL: srv.URL}}
	n.Apply(s)
	return n, s
}

func TestOutlierSeparateImmediateAsyncDurableCooldown(t *testing.T) {
	received := make(chan Alert, 10)
	n, s := outlierFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a Alert
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
			t.Error(err)
		}
		received <- a
	}))
	now := time.Now()
	n.now = func() time.Time { return now }
	path := filepath.Join(t.TempDir(), "alerts.json")
	n.Remember(path)
	ready := n.OutlierReady()
	n.RecordInspectionLimit("app.example", 1000, "block_notify", "blocked", "fields")
	n.RecordFieldOutlier("app.example", "POST", "/api/123?DO_NOT_KEEP=secret", 1001, 20, 1000, "blocked")
	select {
	case <-ready:
	default:
		t.Fatal("no immediate async wake")
	}
	select {
	case <-received:
		t.Fatal("Record performed network I/O")
	default:
	}
	n.FlushFieldOutliers(context.Background())
	a := <-received
	if a.Title != "Unusual field count" || !strings.HasPrefix(a.Key, "field-outlier:") || len(a.InspectionLimits) != 0 {
		t.Fatal(a)
	}
	for k, v := range map[string]string{"host": "app.example", "method": "POST", "path": "/api/{id}", "count": "1001", "learned_max": "20", "limit": "1000", "action": "blocked"} {
		if a.Fields[k] != v {
			t.Errorf("field %s=%q want %q", k, a.Fields[k], v)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "DO_NOT_KEEP") || !strings.Contains(string(raw), "Unusual field count") {
		t.Fatal("durability/privacy")
	}
	// Method and raw numeric IDs do not bypass the host+normalised-path cooldown.
	n.RecordFieldOutlier("app.example", "GET", "/api/456", 1002, 20, 1000, "allowed_partial")
	n.FlushFieldOutliers(context.Background())
	select {
	case a := <-received:
		t.Fatal("cooldown bypass", a)
	default:
	}
	n.Tick(context.Background(), Probe{EngineOK: true})
	if a = <-received; a.Key != "inspection-limits" {
		t.Fatal("merged routine alert", a)
	}
	now = now.Add(time.Duration(s.CooldownMin) * time.Minute)
	n.RecordFieldOutlier("app.example", "GET", "/api/789", 1002, 20, 1000, "allowed_partial")
	n.FlushFieldOutliers(context.Background())
	if a = <-received; a.Title != "Unusual field count" {
		t.Fatal(a)
	}
}

func TestOutlierCapsOptOutAndMetadata(t *testing.T) {
	n, s := outlierFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	s.Enabled = false
	n.Apply(s)
	n.RecordFieldOutlier("app.example", "POST", "/x", 1001, 1, 1000, "blocked")
	if st := n.FieldOutlierStats(); st.Keys != 0 || st.Pending != 0 {
		t.Fatal("opt out", st)
	}
	s.Enabled = true
	n.Apply(s)
	for _, v := range []struct{ h, m, p, a string }{
		{"bad\n.example", "POST", "/x", "blocked"}, {strings.Repeat("a", 254), "POST", "/x", "blocked"},
		{"app.example", strings.Repeat("G", 33), "/x", "blocked"}, {"app.example", "POST", "/" + strings.Repeat("x", 2048), "blocked"},
		{"app.example", "POST", "/x", "secret body"}, {"app.example", "POST", "/x#fragment", "blocked"},
	} {
		n.RecordFieldOutlier(v.h, v.m, v.p, 1001, 1, 1000, v.a)
	}
	if st := n.FieldOutlierStats(); st.Keys != 0 {
		t.Fatal("invalid retained", st)
	}
	for i := 0; i < 201; i++ {
		n.RecordFieldOutlier("app.example", "POST", fmt.Sprintf("/path-%d", i), 1001, 1, 1000, "blocked")
	}
	if st := n.FieldOutlierStats(); st.Keys != 200 || st.Pending != 200 || st.Dropped != 1 {
		t.Fatal(st)
	}
	for i := 0; i < 4801; i++ {
		n.RecordFieldOutlier(fmt.Sprintf("h%d.example", i), "POST", "/x", 1001, 1, 1000, "blocked")
	}
	if st := n.FieldOutlierStats(); st.Keys != 5000 || st.Pending != 5000 || st.Dropped != 2 {
		t.Fatal(st)
	}
	s.Enabled = false
	n.Apply(s)
	// Disabled calls must not retain new metadata; pending old records are discarded by flush.
	n.FlushFieldOutliers(context.Background())
	if st := n.FieldOutlierStats(); st.Pending != 0 {
		t.Fatal(st)
	}
}

func TestOutlierDeliveryBudgetAndQueueFailure(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	n, _ := outlierFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { mu.Lock(); calls++; mu.Unlock() }))
	for i := 0; i < 210; i++ {
		n.RecordFieldOutlier(fmt.Sprintf("h%d.example", i), "POST", "/x", 1001, 1, 1000, "blocked")
	}
	n.FlushFieldOutliers(context.Background())
	mu.Lock()
	got := calls
	mu.Unlock()
	if got != maxAlertTargetsPerTick {
		t.Fatalf("budget got %d want %d", got, maxAlertTargetsPerTick)
	}
	// Retries stay in the existing outbox; no direct second delivery path.
	n.Tick(context.Background(), Probe{EngineOK: true})
	mu.Lock()
	got = calls
	mu.Unlock()
	if got != 210 {
		t.Fatal(got)
	}
	n.Remember(filepath.Join(t.TempDir(), "alerts.json"))
	n.writeAlertState = func(string, []byte) error { return fmt.Errorf("synthetic persistence failure") }
	n.RecordFieldOutlier("new.example", "POST", "/x", 1001, 1, 1000, "blocked")
	n.FlushFieldOutliers(context.Background())
	mu.Lock()
	got = calls
	mu.Unlock()
	if got != 210 || n.Stats().LastError == "" {
		t.Fatal("delivered without durable enqueue", got, n.Stats())
	}
}

func TestOutlierConcurrentBound(t *testing.T) {
	n, _ := outlierFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 300; j++ {
				n.RecordFieldOutlier("app.example", "POST", fmt.Sprintf("/path-%d", j), 1001, 1, 1000, "blocked")
				n.FieldOutlierStats()
			}
		}(i)
	}
	wg.Wait()
	if st := n.FieldOutlierStats(); st.Keys != 200 || st.Pending != 200 {
		t.Fatal(st)
	}
}
