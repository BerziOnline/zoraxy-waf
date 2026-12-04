package alerts

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOutlierFlushPreservesExceptionOutboxAndLegacy(t *testing.T) {
	n, s := outlierFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	now := time.Now()
	n.now = func() time.Time { return now }
	s.ExceptionExpiryDays = 14
	n.Apply(s)
	n.Tick(context.Background(), Probe{EngineOK: true, Exceptions: map[string]Expiring{"current": {Label: "synthetic", ExpiresAt: now.Add(48 * time.Hour)}}})
	n.mu.Lock()
	n.queue.Legacy = map[string]time.Time{"exception:legacy@synthetic": now}
	n.mu.Unlock()
	n.RecordFieldOutlier("app.example", "POST", "/x", 1001, 1, 1000, "blocked")
	n.FlushFieldOutliers(context.Background())
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.queue.Legacy) != 1 {
		t.Fatal("outlier flush erased legacy expiry receipt")
	}
	found := false
	for _, e := range n.queue.Entries {
		if strings.HasPrefix(e.Alert.Key, "exception:current@") {
			found = true
		}
	}
	if !found {
		t.Fatal("outlier flush erased unresolved exception warning")
	}
}

func TestOutlierFlushDoesNotResurrectExpiredWarnings(t *testing.T) {
	n, _ := outlierFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("expired warning resurrected") }))
	now := time.Now()
	n.now = func() time.Time { return now }
	n.mu.Lock()
	n.queue.Legacy = map[string]time.Time{"exception:ancient@synthetic": now.Add(-374 * 24 * time.Hour)}
	n.queue.Entries = []*queuedAlert{{Alert: Alert{Key: "exception:expired@synthetic", Fields: map[string]string{"expires_at": now.Add(-8 * 24 * time.Hour).Format(time.RFC3339)}}, Targets: map[string]string{"fake": deliveryPending}, Until: now.Add(-time.Hour)}}
	n.mu.Unlock()
	n.FlushFieldOutliers(context.Background())
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.queue.Entries) != 0 || len(n.queue.Legacy) != 0 {
		t.Fatal("expired warning requeued", len(n.queue.Entries), len(n.queue.Legacy))
	}
}

func TestOutlierLargestMetadataFitsDurableEnvelope(t *testing.T) {
	received := make(chan Alert, 1)
	n, _ := outlierFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a Alert
		json.NewDecoder(r.Body).Decode(&a)
		received <- a
	}))
	host := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60)
	path := "/" + strings.Repeat("-", 2047)
	n.RecordFieldOutlier(host, strings.Repeat("G", 32), path, int(^uint(0)>>1), int(^uint(0)>>1), 10000, "allowed_partial")
	n.FlushFieldOutliers(context.Background())
	select {
	case a := <-received:
		b, err := json.Marshal(a)
		if err != nil || len(b) > maxAlertBytes || a.Fields["count"] != "2147483647" || a.Fields["learned_max"] != "2147483647" {
			t.Fatal("unbounded envelope", len(b), err, a.Fields)
		}
	default:
		t.Fatal("maximum valid metadata was not delivered")
	}
}
