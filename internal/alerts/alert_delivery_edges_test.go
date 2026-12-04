package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/testutil/smtpfixture"
)

func retryFixture(t *testing.T, replies map[string][]int) (*Notifier, *smtpfixture.Server, *time.Time, Settings, Probe, string) {
	t.Helper()
	srv := smtpfixture.New(t, replies)
	clock := time.Date(2026, 11, 14, 8, 0, 0, 0, time.UTC)
	s := reportMailSettings(srv.Port())
	s.Enabled = true
	p := Probe{EngineOK: true, Exceptions: map[string]Expiring{"x": {Label: "original snapshot", ExpiresAt: clock.Add(5 * 24 * time.Hour)}}}
	path := filepath.Join(t.TempDir(), "alerts.json")
	n := New("test", func() time.Time { return clock })
	n.Remember(path)
	n.Apply(s)
	return n, srv, &clock, s, p, path
}

func TestAlertRetryEditsAndRemovedDestinations(t *testing.T) {
	for _, change := range []string{"names-order", "replace", "delete", "disable", "expiry-off"} {
		t.Run(change, func(t *testing.T) {
			n, srv, clock, s, p, path := retryFixture(t, map[string][]int{"b@example.com": {450}})
			n.Tick(context.Background(), p)
			edited := s.Clone()
			switch change {
			case "names-order":
				edited.Sinks[0].Name = "changed"
				edited.Sinks[0].To = "Renamed <b@example.com>, a@example.com"
			case "replace":
				edited.Sinks[0].To = "a@example.com, c@example.com"
			case "delete":
				edited.Sinks = nil
			case "disable":
				edited.Enabled = false
			case "expiry-off":
				edited.ExceptionExpiryDays = 0
			}
			n.Apply(edited)
			*clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
			n.Tick(context.Background(), p)
			if change == "names-order" {
				assertAlertCounts(t, srv, 1, 1, 2, 1)
			} else {
				assertAlertCounts(t, srv, 1, 1, 1, 0)
			}
			if a, _ := srv.Counts("c@example.com"); a != 0 {
				t.Fatal("new destination inherited historical message")
			}
			n = New("test", func() time.Time { return *clock })
			n.Remember(path)
			n.Apply(s)
			n.Tick(context.Background(), p)
			if change == "names-order" {
				assertAlertCounts(t, srv, 1, 1, 2, 1)
			} else {
				assertAlertCounts(t, srv, 1, 1, 1, 0)
			}
		})
	}
}

func TestAlertRetryFrozenPayloadAndCooldown(t *testing.T) {
	n, srv, clock, s, p, _ := retryFixture(t, map[string][]int{"b@example.com": {450}})
	n.Tick(context.Background(), p)
	p.Exceptions["x"] = Expiring{Label: "replacement label", ExpiresAt: p.Exceptions["x"].ExpiresAt}
	for i := 0; i < 30; i++ {
		n.Tick(context.Background(), p)
	}
	assertAlertCounts(t, srv, 1, 1, 1, 0)
	*clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 1, 1, 2, 1)
	a, b := srv.Messages("a@example.com"), srv.Messages("b@example.com")
	if !strings.Contains(a[0], "original snapshot") || !strings.Contains(b[0], "original snapshot") || strings.Contains(b[0], "replacement label") {
		t.Fatal("queued payload mutated")
	}
}

func TestAlertRetryPersistenceFailureStopsBeforeNextAddress(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(fmt.Sprint(after), func(t *testing.T) {
			n, srv, clock, s, p, path := retryFixture(t, nil)
			var logs bytes.Buffer
			old := log.Writer()
			log.SetOutput(&logs)
			defer log.SetOutput(old)
			obstruct := func() {
				if after {
					if err := os.Remove(path); err != nil {
						t.Error(err)
					}
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Error(err)
				}
			}
			if after {
				srv.OnData(obstruct)
			} else {
				obstruct()
			}
			n.Tick(context.Background(), p)
			want := 0
			if after {
				want = 1
			}
			assertAlertCounts(t, srv, want, want, 0, 0)
			if !strings.Contains(n.Stats().LastError, "not saved") {
				t.Fatal("disk failure hidden", n.Stats())
			}
			*clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
			n.Tick(context.Background(), p)
			assertAlertCounts(t, srv, want, want, 0, 0)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			*clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
			n.Tick(context.Background(), p)
			assertAlertCounts(t, srv, 1, 1, 1, 1)
			st, err := os.Stat(path)
			if err != nil || st.Mode().Perm() != 0600 {
				t.Fatal("journal permissions", st, err)
			}
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, forbidden := range []string{"a@example.com", "b@example.com", s.SMTP.Host, "password", "token"} {
				if strings.Contains(string(b), forbidden) || strings.Contains(logs.String(), forbidden) {
					t.Fatal("journal/log leaked destination or settings")
				}
			}
			n = New("test", func() time.Time { return *clock })
			n.Remember(path)
			n.Apply(s)
			n.Tick(context.Background(), p)
			assertAlertCounts(t, srv, 1, 1, 1, 1)
		})
	}
}

func TestAlertRetryUnknownAcceptanceSurvivesRestart(t *testing.T) {
	n, srv, clock, s, p, path := retryFixture(t, nil)
	srv.LoseNextReply()
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 1, 1, 1, 1)
	if !strings.Contains(n.Stats().LastError, "unknown") {
		t.Fatal("lost acknowledgement claimed success")
	}
	n = New("test", func() time.Time { return *clock })
	n.Remember(path)
	n.Apply(s)
	if !strings.Contains(n.Stats().LastError, "unknown") {
		t.Fatal("restart hid uncertainty")
	}
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 1, 1, 1, 1)
	*clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 2, 2, 1, 1) // unavoidable duplicate of unknown A, never repeat confirmed B
	if n.Stats().LastError != "" {
		t.Fatal("confirmed retry should resolve uncertainty", n.Stats())
	}
}

func TestAlertRetryShutdownAndMidSendOptOut(t *testing.T) {
	for _, mode := range []string{"cancel-before", "cancel-data", "disable-data", "delete-data"} {
		t.Run(mode, func(t *testing.T) {
			n, srv, clock, s, p, _ := retryFixture(t, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "cancel-before":
				cancel()
			case "cancel-data":
				srv.OnData(cancel)
			case "disable-data":
				srv.OnData(func() { off := s.Clone(); off.Enabled = false; n.Apply(off) })
			case "delete-data":
				srv.OnData(func() { off := s.Clone(); off.Sinks = nil; n.Apply(off) })
			}
			n.Tick(ctx, p)
			a, _ := srv.Counts("a@example.com")
			b, _ := srv.Counts("b@example.com")
			if b != 0 || mode == "cancel-before" && a != 0 {
				t.Fatal("shutdown/opt-out still sent", a, b)
			}
			*clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
			if mode == "disable-data" || mode == "delete-data" {
				n.Apply(s)
				n.Tick(context.Background(), p)
				if b, _ := srv.Counts("b@example.com"); b != 0 {
					t.Fatal("cancelled queue revived")
				}
			} else {
				n.Tick(context.Background(), p)
				if b, d := srv.Counts("b@example.com"); b != 1 || d != 1 {
					t.Fatal("shutdown lost unattempted recipient")
				}
			}
		})
	}
}

func TestAlertRetryNoBackgroundForManual(t *testing.T) {
	for _, report := range []bool{false, true} {
		t.Run(fmt.Sprint(report), func(t *testing.T) {
			n, srv, clock, s, _, _ := retryFixture(t, map[string][]int{"b@example.com": {450}})
			var err error
			if report {
				err = n.Report(context.Background(), "manual", "body", nil)
			} else {
				err = n.Test(context.Background())
			}
			if err == nil {
				t.Fatal("partial receipt concealed")
			}
			*clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
			n.Tick(context.Background(), Probe{EngineOK: true})
			assertAlertCounts(t, srv, 1, 1, 1, 0)
			if len(n.queue.Entries) != 0 {
				t.Fatal("manual operation enqueued unexpected retry")
			}
		})
	}
}

func TestAlertRetryThresholdAndRemoval(t *testing.T) {
	n, srv, clock, s, p, _ := retryFixture(t, map[string][]int{"b@example.com": {450, 450, 450}})
	n.Tick(context.Background(), p)
	// Last-day is a distinct warning; stale initial warning must not retry too.
	*clock = p.Exceptions["x"].ExpiresAt.Add(-24 * time.Hour)
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 2, 2, 2, 0)
	*clock = p.Exceptions["x"].ExpiresAt
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 3, 3, 3, 0)
	*clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
	p.Exceptions = nil
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 3, 3, 3, 0)
	if len(n.queue.Entries) != 0 {
		t.Fatal("removed exception retained stale warning")
	}
}

func TestAlertRetryLegacyAndCorruptJournal(t *testing.T) {
	for _, mode := range []string{"legacy", "corrupt", "future"} {
		t.Run(mode, func(t *testing.T) {
			n, srv, clock, s, p, path := retryFixture(t, nil)
			key := "exception:x@" + p.Exceptions["x"].ExpiresAt.UTC().Format(time.RFC3339)
			var b []byte
			switch mode {
			case "legacy":
				b, _ = json.Marshal(map[string]time.Time{key: *clock})
			case "corrupt":
				b = []byte(`{"a@example.com":garbage`)
			case "future":
				b = []byte(`{"delivery_version":999}`)
			}
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			old := log.Writer()
			log.SetOutput(&logs)
			defer log.SetOutput(old)
			n.Remember(path)
			n.Apply(s)
			n.Tick(context.Background(), p)
			assertAlertCounts(t, srv, 0, 0, 0, 0)
			if mode != "legacy" && (!strings.Contains(n.Stats().LastError, "unknown") || strings.Contains(logs.String(), "a@example.com")) {
				t.Fatal("unreadable state hidden or logged raw")
			}
		})
	}
}

func TestAlertRetryQueueBoundsAndTTL(t *testing.T) {
	n, srv, clock, s, _, _ := retryFixture(t, map[string][]int{"a@example.com": {450}, "b@example.com": {450}})
	p := Probe{EngineOK: false}
	n.Tick(context.Background(), p)
	*clock = clock.Add(alertRetryLifetime)
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 1, 0, 1, 0)
	if len(n.queue.Entries) != 0 || !strings.Contains(n.Stats().LastError, "without confirmed") {
		t.Fatal("expired event not visibly retired")
	}
	// Capacity applies before network work; payload and entry bounds are independent.
	n.mu.Lock()
	pending := make([]Alert, maxQueuedAlerts+1)
	for i := range pending {
		pending[i] = Alert{Key: fmt.Sprintf("exception:%d", i), Message: "fixture"}
	}
	n.queueAlertsLocked(pending, s, *clock)
	if len(n.queue.Entries) != maxQueuedAlerts || !strings.Contains(n.queue.Notice, "capacity") {
		t.Error("queue is not bounded")
	}
	n.mu.Unlock()
	b, err := os.ReadFile(n.statePath)
	if err != nil || len(b) > maxAlertStateBytes {
		t.Fatal("state size", len(b), err)
	}
}
