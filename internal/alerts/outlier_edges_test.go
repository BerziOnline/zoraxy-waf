package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestOutlierRestartFailureRetryAndFrozenMetadata(t *testing.T) {
	var mu sync.Mutex
	var delivered []Alert
	fail := true
	n, s := outlierFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a Alert
		json.NewDecoder(r.Body).Decode(&a)
		mu.Lock()
		defer mu.Unlock()
		delivered = append(delivered, a)
		if fail {
			w.WriteHeader(503)
		}
	}))
	now := time.Now()
	n.now = func() time.Time { return now }
	path := filepath.Join(t.TempDir(), "alerts.json")
	n.Remember(path)
	n.RecordFieldOutlier("app.example", "POST", "/api/123?password=RAW_PRIVATE", 2000, 2, 1000, "blocked")
	n.FlushFieldOutliers(context.Background())
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "RAW_PRIVATE") {
		t.Fatal("query persisted")
	}
	n = New("fixture", func() time.Time { return now })
	n.Remember(path)
	n.Apply(s)
	n.RecordFieldOutlier("app.example", "POST", "/api/456", 3000, 3, 1000, "would_block")
	n.FlushFieldOutliers(context.Background())
	mu.Lock()
	got := len(delivered)
	fail = false
	mu.Unlock()
	if got != 1 {
		t.Fatalf("restart bypassed cooldown: %d", got)
	}
	now = now.Add(time.Duration(s.CooldownMin) * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true})
	mu.Lock()
	defer mu.Unlock()
	if len(delivered) != 2 || delivered[1].Fields["count"] != "2000" || delivered[1].Fields["action"] != "blocked" {
		t.Fatal("retry altered metadata", delivered)
	}
}

func TestOutlierNoReplayAfterDisableReenable(t *testing.T) {
	n, s := outlierFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("replayed disabled alert") }))
	n.RecordFieldOutlier("app.example", "POST", "/x", 1001, 1, 1000, "blocked")
	s.Enabled = false
	n.Apply(s)
	s.Enabled = true
	n.Apply(s)
	n.FlushFieldOutliers(context.Background())
	if st := n.FieldOutlierStats(); st.Pending != 0 {
		t.Fatal(st)
	}
}

func TestOutlierRestartCooldownKeysCountTowardCaps(t *testing.T) {
	n, s := outlierFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	now := time.Now()
	n.now = func() time.Time { return now }
	path := filepath.Join(t.TempDir(), "alerts.json")
	n.Remember(path)
	n.mu.Lock()
	for i := 0; i < maxOutliersPerHost; i++ {
		p := fmt.Sprintf("/old-%d", i)
		n.queue.Entries = append(n.queue.Entries, &queuedAlert{Alert: Alert{Key: outlierKey("app.example", p), Time: now, Fields: map[string]string{"host": "app.example", "path": p}}, Targets: map[string]string{}, Until: now.Add(time.Hour)})
	}
	n.queue.dirty = true
	if err := n.saveAlertsLocked(); err != nil {
		t.Fatal(err)
	}
	n.mu.Unlock()
	n = New("fixture", func() time.Time { return now })
	n.Remember(path)
	n.Apply(s)
	n.RecordFieldOutlier("app.example", "POST", "/new", 1001, 1, 1000, "blocked")
	if st := n.FieldOutlierStats(); st.Keys != maxOutliersPerHost || st.Pending != 0 || st.Dropped != 1 {
		t.Fatal("restart bypassed per-host cap", st)
	}
}

func TestOutlierPendingNotLostWhenQueueFull(t *testing.T) {
	n, _ := outlierFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	now := time.Now()
	n.now = func() time.Time { return now }
	// Existing unresolved unrelated messages fill the bounded durable outbox.
	n.mu.Lock()
	for i := 0; i < maxQueuedAlerts; i++ {
		n.queue.Entries = append(n.queue.Entries, &queuedAlert{Alert: Alert{Key: fmt.Sprintf("test:%d", i)}, Targets: map[string]string{"fake": deliveryPending}, Next: now.Add(time.Hour), Until: now.Add(24 * time.Hour)})
	}
	n.mu.Unlock()
	n.RecordFieldOutlier("app.example", "POST", "/x", 1001, 1, 1000, "blocked")
	n.FlushFieldOutliers(context.Background())
	if st := n.FieldOutlierStats(); st.Pending != 1 {
		t.Fatal("lost under outbox pressure", st)
	}
	if !strings.Contains(n.Stats().LastError, "capacity") {
		t.Fatal(n.Stats())
	}
}
