package history

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAttacksLeaveOutOwnNetworkAndLimits(t *testing.T) {
	now := time.Date(2026, 6, 22, 12, 30, 0, 0, time.UTC)
	s := New(t.TempDir(), func() time.Time { return now })
	if s.Unsorted() {
		t.Fatal("a new history has nothing to sort")
	}
	s.RecordFlagged("blocked", "attack")
	s.RecordFlagged("would_block", "attack")
	s.RecordFlagged("blocked", "own")
	s.RecordFlagged("would_block", "own")
	s.RecordFlagged("blocked", "limit")
	s.RecordFlagged("would_block", "limit")
	s.RecordFlagged("would_block", "limit")
	s.Record("allowed")
	c := s.Summary(time.UTC).Today
	if c.Attacks() != 2 || c.AttacksPassed() != 1 || c.Own != 2 || c.OwnPassed != 1 || c.Limited != 3 || c.LimitedPassed != 2 || c.Flagged() != 7 || c.Hits() != 4 || c.Total() != 8 {
		t.Fatalf("%+v", c)
	}
	if (Counts{Blocked: 1, Own: 5}).Attacks() != 0 {
		t.Error("counters must never wrap around")
	}
}

// The first start after the update sorts what the event log still holds.
func TestOlderHistoryIsSortedOnce(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 6, 22, 12, 30, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	h := now.Add(-3*time.Hour).Unix() / 3600 * 3600
	b, _ := json.Marshal(map[string]any{"version": 1, "hours": []map[string]any{{"t": h, "allowed": 5, "blocked": 3, "would_block": 1}}})
	if err := os.WriteFile(filepath.Join(dir, "history.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(dir, clock)
	if !s.Unsorted() || s.Summary(time.UTC).Today.Attacks() != 4 {
		t.Fatal("before sorting everything counts as an attack, as it used to")
	}
	at := time.Unix(h+60, 0)
	s.Sort([]Flagged{{at, "limit", false, 2}, {at, "own", true, 1}, {at.Add(-48 * time.Hour), "own", false, 1}, {at, "limit", false, 9}, {at, "attack", false, 1}})
	c := s.Summary(time.UTC).Today
	if c.Limited != 3 || c.Own != 1 || c.OwnPassed != 1 || c.Attacks() != 0 || c.Flagged() != 4 {
		t.Fatalf("never more than were counted in that hour: %+v", c)
	}
	s.Sort([]Flagged{{at, "limit", false, 1}}) // a second call must not count twice
	if got := s.Summary(time.UTC); got.Today != c || got.MixedUntil != nil {
		t.Fatalf("sorted once, complete: %+v", got)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if again := New(dir, clock); again.Unsorted() || again.Summary(time.UTC).Today != c {
		t.Fatalf("sorted once, kept: %+v", again.Summary(time.UTC).Today)
	}
}

// Hours the event log no longer holds completely keep counting everything as
// attacks; the summary says until when.
func TestSummaryNamesTheMixedDays(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 6, 22, 12, 30, 0, 0, time.UTC)
	old, recent := now.AddDate(0, 0, -5), now.AddDate(0, 0, -1)
	b, _ := json.Marshal(map[string]any{"version": 1, "hours": []map[string]any{{"t": hour(old), "blocked": 3}, {"t": hour(recent), "blocked": 1}}})
	if err := os.WriteFile(filepath.Join(dir, "history.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(dir, func() time.Time { return now })
	s.Sort([]Flagged{{recent, "limit", false, 1}, {old, "limit", false, 2}})
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Store{s, New(dir, func() time.Time { return now })} {
		if got := s.Summary(time.UTC).MixedUntil; got == nil || !got.Equal(time.Date(2026, 6, 18, 0, 0, 0, 0, time.UTC)) {
			t.Fatalf("17 Jun is mixed: %v", got)
		}
	}
	now = now.AddDate(0, 0, 25)
	if got := New(dir, func() time.Time { return now }).Summary(time.UTC).MixedUntil; got != nil {
		t.Fatalf("no longer in the 30 days shown: %v", got)
	}
}

func TestOnlyFlaggedRequestsAreSorted(t *testing.T) {
	s := New(t.TempDir(), nil)
	s.RecordFlagged("blocked", "attack")
	s.RecordFlagged("allowed", "own")
	if c := s.Summary(time.UTC).H24; c.Own != 0 || c.Attacks() != 1 {
		t.Fatalf("%+v", c)
	}
}
