package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAlertRetryIntentDurableBeforeSMTPAck(t *testing.T) {
	n, srv, clock, s, p, path := retryFixture(t, nil)
	crashPath := filepath.Join(t.TempDir(), "crash.json")
	srv.OnData(func() {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Error(err)
			return
		}
		var j alertJournal
		if json.Unmarshal(b, &j) != nil || len(j.Entries) != 1 {
			t.Error("intent not durable")
			return
		}
		if j.Entries[0].Targets[reportKey(s.Sinks[0], "a@example.com")] != deliveryUnknown {
			t.Error("in-flight attempt was not unknown")
		}
		if err = os.WriteFile(crashPath, b, 0600); err != nil {
			t.Error(err)
		}
	})
	n.Tick(context.Background(), p)
	crashed := New("test", func() time.Time { return *clock })
	crashed.Remember(crashPath)
	crashed.Apply(s)
	if !strings.Contains(crashed.Stats().LastError, "unknown") {
		t.Fatal("crash lost in-flight uncertainty")
	}
	*clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
	crashed.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 2, 2, 2, 2) // crash image predates both receipts; no exactly-once claim
}

func TestAlertRetryTickBudgetAndConcurrentTicks(t *testing.T) {
	n, srv, clock, s, p, _ := retryFixture(t, nil)
	for i := 0; i < 20; i++ {
		p.Exceptions[fmt.Sprint(i)] = Expiring{Label: "fixture", ExpiresAt: clock.Add(5 * 24 * time.Hour)}
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); n.Tick(context.Background(), p) }()
	}
	wg.Wait()
	assertAlertCounts(t, srv, 21, 21, 21, 21)
	// Populate a new bounded set of independent once-only keys, above one tick's
	// destination budget. The next tick may advance unattempted events, not resend.
	for i := 20; i < 121; i++ {
		p.Exceptions[fmt.Sprint(i)] = Expiring{Label: "fixture", ExpiresAt: clock.Add(5 * 24 * time.Hour)}
	}
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 121, 121, 121, 121)
	if n.Stats().Sent != 242 {
		t.Fatal("unexpected count", n.Stats())
	}
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 122, 122, 122, 122)
	s.Sinks[0].To = "a@example.com"
	n.Apply(s)
}

func TestAlertRetryCapacityPersistsAndOversizedPayloadRejected(t *testing.T) {
	n, _, clock, s, _, path := retryFixture(t, nil)
	n.mu.Lock()
	big := Alert{Key: "engine", Message: strings.Repeat("x", maxAlertBytes)}
	n.queueAlertsLocked([]Alert{big}, s, *clock)
	if len(n.queue.Entries) != 0 {
		t.Error("oversized message queued")
	}
	pending := make([]Alert, maxQueuedAlerts+1)
	for i := range pending {
		pending[i] = Alert{Key: fmt.Sprintf("exception:%d", i), Message: "fixture"}
	}
	n.queueAlertsLocked(pending, s, *clock)
	if err := n.saveAlertsLocked(); err != nil {
		t.Error(err)
	}
	n.mu.Unlock()
	b, err := os.ReadFile(path)
	if err != nil || len(b) > maxAlertStateBytes {
		t.Fatal("bounded persisted state", len(b), err)
	}
	var j alertJournal
	if json.Unmarshal(b, &j) != nil || len(j.Entries) != maxQueuedAlerts || !strings.Contains(j.Notice, "capacity") {
		t.Fatal("bound not persisted")
	}
	restored := New("test", nil)
	restored.Remember(path)
	if restored.queueBlocked || len(restored.queue.Entries) != maxQueuedAlerts {
		t.Fatal("bounded state not reloadable")
	}
}
