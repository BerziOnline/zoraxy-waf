package tally

import (
	"testing"
	"time"
)

// Older rankings mixed attacks with the admin's own apps and size limits.
// Days the event log covers are counted again; older days stay as they are.
func TestRebuildReplacesCoveredDaysOnly(t *testing.T) {
	dir := t.TempDir()
	day := func(d, h int) time.Time { return time.Date(2026, 6, d, h, 0, 0, 0, time.UTC) }
	s := New(dir, time.UTC)
	add := func(at time.Time, ip, country, cat string) {
		s.Add(Attack{Time: at, IP: ip, Country: country, Host: "app.example", Category: cat})
	}
	add(day(10, 1), "192.0.2.1", "DE", "Unknown")
	add(day(10, 2), "192.0.2.1", "DE", "Unknown")
	add(day(20, 1), "192.0.2.1", "DE", "Unknown")
	add(day(20, 2), "192.0.2.9", "FR", "SQL injection")
	add(day(21, 2), "192.168.1.8", "", "SQL injection")
	s.old = map[string]bool{"2026-06-10": true, "2026-06-20": true, "2026-06-21": true} // as an older version wrote them
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s = New(dir, time.UTC)
	if !s.Unsorted() || s.Fresh() {
		t.Fatal("day files without the mark ask for a rebuild")
	}
	s.Rebuild([]Stored{
		{Attack{Time: day(10, 2), IP: "192.0.2.1", Host: "app.example", Category: "SQL injection"}, true}, // the other one is gone
		{Attack{Time: day(20, 1), IP: "192.0.2.1", Host: "app.example", Category: "Body too large"}, false},
		{Attack{Time: day(20, 2), IP: "192.0.2.9", Host: "app.example", Category: "SQL injection"}, true},
		{Attack{Time: day(21, 2), IP: "192.168.1.8", Host: "app.example", Category: "SQL injection"}, false},
	})
	check := func(s *Store) {
		t.Helper()
		p := s.Period(day(20, 0), day(22, 0), 5)
		if p.Attacks != 1 || p.MixedUntil != nil || len(p.IPs) != 1 || p.IPs[0].IP != "192.0.2.9" || p.IPs[0].Country != "FR" || len(p.Countries) != 1 {
			t.Fatalf("20 and 21 Jun counted again, known country kept: %+v", p)
		}
		if p := s.Period(day(10, 0), day(22, 0), 5); p.Attacks != 3 || p.MixedUntil == nil || !p.MixedUntil.Equal(day(11, 0)) || p.Categories[0].Key != "Unknown" {
			t.Fatalf("10 Jun is no longer complete in the log, stays and is named: %+v", p)
		}
		if s.Unsorted() {
			t.Fatal("only once")
		}
	}
	check(s)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	check(New(dir, time.UTC))
	if New(t.TempDir(), time.UTC).Unsorted() {
		t.Fatal("an empty store has nothing to rebuild")
	}
}

// A flush can stop halfway (full disk). The next start must leave the days
// that are already counted anew alone: the log may hold less by then.
func TestRebuildLeavesSortedDaysAlone(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 6, 20, 2, 0, 0, 0, time.UTC)
	s := New(dir, time.UTC)
	s.Add(Attack{Time: at, IP: "192.0.2.9", Host: "app.example", Category: "SQL injection"})
	s.Add(Attack{Time: at.AddDate(0, 0, 1), IP: "192.0.2.9", Host: "app.example", Category: "Unknown"})
	s.old = map[string]bool{"2026-06-21": true}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s = New(dir, time.UTC)
	s.Rebuild([]Stored{{Attack{Time: at.Add(time.Hour), IP: "192.168.1.8", Host: "app.example", Category: "SQL injection"}, false}}) // own network, the attack is gone
	if p := s.Period(at.Add(-time.Hour), at.Add(time.Hour), 5); p.Attacks != 1 {
		t.Fatalf("a sorted day lost its attack: %+v", p)
	}
}
