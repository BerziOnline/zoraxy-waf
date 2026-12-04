package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPreSendWriteFailureIsNotUnknown(t *testing.T) {
	n, srv, clock, s, p, _ := retryFixture(t, map[string][]int{"b@example.com": {450}})
	a, b := reportKey(s.Sinks[0], "a@example.com"), reportKey(s.Sinks[0], "b@example.com")
	injected := false
	n.writeAlertState = func(path string, raw []byte) error {
		var j alertJournal
		if err := json.Unmarshal(raw, &j); err != nil {
			return err
		}
		if !injected && len(j.Entries) == 1 && j.Entries[0].Targets[a] == deliveryAccepted && j.Entries[0].Targets[b] == deliveryUnknown {
			injected = true
			return os.ErrPermission
		}
		return writeAlertJournal(path, raw)
	}
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 1, 1, 0, 0)
	if !injected || strings.Contains(n.Stats().LastError, "unknown") {
		t.Fatalf("unattempted B falsely unknown: %s", n.Stats().LastError)
	}
	*clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 1, 1, 1, 0)
	if strings.Contains(n.Stats().LastError, "unknown") {
		t.Fatal("known refusal left false unknown")
	}
}

func TestEngineNewOutageNotCoalescedWithOld(t *testing.T) {
	n, srv, clock, s, _, _ := retryFixture(t, map[string][]int{"b@example.com": {450}})
	n.Tick(context.Background(), Probe{EngineOK: false, EngineDetail: "first outage"})
	*clock = clock.Add(time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true})
	*clock = clock.Add(time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: false, EngineDetail: "second outage"})
	assertAlertCounts(t, srv, 3, 3, 3, 2)
	*clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: false})
	assertAlertCounts(t, srv, 3, 3, 3, 2) // retired old outage must not arrive after recovery/new outage
	if messages := srv.Messages("a@example.com"); !strings.Contains(messages[2], "second outage") {
		t.Fatal("fresh outage missing")
	}
}

func TestInvalidSettingsRemainVisibleAndOptOutCancels(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		t.Run(fmt.Sprint(disabled), func(t *testing.T) {
			n, srv, clock, s, p, _ := retryFixture(t, map[string][]int{"b@example.com": {450}})
			n.Tick(context.Background(), p)
			bad := s.Clone()
			bad.Sinks[0].To = "not-an-address"
			bad.Enabled = !disabled
			n.Apply(bad)
			*clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
			before := n.queue.Entries[0].Next
			n.Tick(context.Background(), p)
			if !disabled && (!strings.Contains(n.Stats().LastError, "invalid") || n.queue.Entries[0].Next != before) {
				t.Fatal("invalid settings hidden or retry time advanced", n.Stats())
			}
			n.Apply(s)
			n.Tick(context.Background(), p)
			if disabled {
				assertAlertCounts(t, srv, 1, 1, 1, 0)
			} else {
				assertAlertCounts(t, srv, 1, 1, 2, 1)
			}
		})
	}
}

func TestNullAlertJournalFailsClosed(t *testing.T) {
	n, srv, _, s, p, path := retryFixture(t, nil)
	if err := os.WriteFile(path, []byte("null"), 0600); err != nil {
		t.Fatal(err)
	}
	n.Remember(path)
	n.Apply(s)
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 0, 0, 0, 0)
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "null" {
		t.Fatal("null alert state overwritten")
	}
	if !strings.Contains(n.Stats().LastError, "unknown") {
		t.Fatal("null alert state not diagnostic")
	}
}

func TestBudgetSplitsEntryWithoutCooldown(t *testing.T) {
	n, srv, clock, s, p, _ := retryFixture(t, nil)
	n.statePath = "" // network budget, not filesystem throughput
	s.Sinks[0].To += ", c@example.com"
	n.Apply(s)
	for i := 0; i < 66; i++ {
		p.Exceptions[fmt.Sprint(i)] = Expiring{Label: "fixture", ExpiresAt: clock.Add(5 * 24 * time.Hour)}
	}
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 67, 67, 67, 67)
	if a, d := srv.Counts("c@example.com"); a != 66 || d != 66 {
		t.Fatal("budget not enforced", a, d)
	}
	n.Tick(context.Background(), p)
	if a, d := srv.Counts("c@example.com"); a != 67 || d != 67 {
		t.Fatal("unattempted C held behind cooldown", a, d)
	}
}
