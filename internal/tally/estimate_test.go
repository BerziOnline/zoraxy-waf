package tally

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A key that took the place of another carries over its count: the ranking
// says by how much a count may be too high, and that more IPs were seen.
func TestGivenUpKeysAreMarkedAsEstimates(t *testing.T) {
	s := New(t.TempDir(), berlin)
	for i := 0; i < maxKeys; i++ {
		ip := fmt.Sprintf("10.0.%d.%d", i/250, i%250)
		s.Add(Attack{Time: at("2026-11-02 08:00"), IP: ip, Host: "h" + ip, Category: "SQL injection"})
	}
	s.Add(Attack{Time: at("2026-11-02 09:00"), IP: "203.0.113.9", Host: "new.example", Category: "SQL injection"})
	p := s.Period(at("2026-11-02 00:00"), at("2026-11-03 00:00"), maxKeys+1)
	if !p.MoreIPs || p.DistinctIPs != maxKeys {
		t.Fatalf("more IPs than listed: %v %d", p.MoreIPs, p.DistinctIPs)
	}
	for _, r := range p.IPs {
		if r.IP == "203.0.113.9" && (r.Count != 2 || r.Over != 1) {
			t.Fatalf("the newcomer counts 1 of its own and 1 taken over: %+v", r)
		}
	}
	for _, r := range p.Hosts {
		if r.Key == "new.example" && r.Over != 1 {
			t.Fatalf("host taken over: %+v", r)
		}
	}
}

// Countries looked up later count the attacks that waited for them.
func TestAddCountryCountsTheWaitingAttacks(t *testing.T) {
	s := New(t.TempDir(), berlin)
	for i := 0; i < 3; i++ {
		s.Add(Attack{Time: at("2026-11-02 08:00"), IP: "203.0.113.7", Host: "shop.example", Category: "SQL injection"})
	}
	s.AddCountry("203.0.113.7", "UA", at("2026-11-02 08:05"), 3)
	s.AddCountry("203.0.113.7", "UA", at("2026-10-01 08:05"), 1) // a day not on record: ignored
	p := s.Period(at("2026-11-02 00:00"), at("2026-11-03 00:00"), 5)
	if len(p.Countries) != 1 || p.Countries[0].Key != "UA" || p.Countries[0].Count != 3 || p.Countries[0].IPs != 1 || p.IPs[0].Country != "UA" {
		t.Fatalf("countries %+v ips %+v", p.Countries, p.IPs)
	}
}

// A failed write keeps the changes for the next flush.
func TestFailedFlushIsRetried(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, berlin)
	s.Add(Attack{Time: at("2026-11-02 08:00"), IP: "203.0.113.7", Host: "shop.example", Category: "SQL injection"})
	os.MkdirAll(filepath.Join(dir, "tally"), 0o700)
	blocker := filepath.Join(dir, "tally", "2026-11-02.json.tmp")
	if err := os.Mkdir(blocker, 0o700); err != nil { // the temp file cannot be written
		t.Fatal(err)
	}
	if err := s.Flush(); err == nil {
		t.Fatal("flush must fail")
	}
	os.Remove(blocker)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tally", "2026-11-02.json")); errors.Is(err, os.ErrNotExist) {
		t.Fatal("the retry must write the file")
	}
}

// One file per day: a flush writes only the days that changed; an old
// single tally.json is taken over once and removed; pruned days lose their file.
func TestDayFilesAndMigration(t *testing.T) {
	dir := t.TempDir()
	old := New(dir, berlin)
	old.Add(Attack{Time: at("2026-11-01 08:00"), IP: "203.0.113.7", Host: "shop.example", Category: "SQL injection"})
	old.Add(Attack{Time: at("2026-11-02 08:00"), IP: "203.0.113.8", Host: "shop.example", Category: "SQL injection"})
	// write the pre-day-file format by hand
	old.mu.Lock()
	f := old.snapshotLocked(nil)
	old.mu.Unlock()
	b, _ := json.Marshal(f)
	os.WriteFile(filepath.Join(dir, fileName), b, 0o600)

	s := New(dir, berlin)
	if s.Fresh() {
		t.Fatal("the legacy file must load")
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, fileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the legacy file must go once the day files are written")
	}
	for _, d := range []string{"2026-11-01", "2026-11-02"} {
		if _, err := os.Stat(filepath.Join(dir, "tally", d+".json")); err != nil {
			t.Fatalf("day file %s: %v", d, err)
		}
	}
	// Only the changed day is written again.
	before, _ := os.Stat(filepath.Join(dir, "tally", "2026-11-01.json"))
	time.Sleep(20 * time.Millisecond)
	s.Add(Attack{Time: at("2026-11-02 09:00"), IP: "203.0.113.9", Host: "shop.example", Category: "XSS"})
	s.Flush()
	after, _ := os.Stat(filepath.Join(dir, "tally", "2026-11-01.json"))
	if !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("an unchanged day must not be written again")
	}
	r := New(dir, berlin)
	if p := r.Period(at("2026-11-01 00:00"), at("2026-11-03 00:00"), 5); p.Attacks != 3 {
		t.Fatalf("reloaded from day files: %+v", p)
	}
	// A day older than the kept window loses its file.
	r.Add(Attack{Time: at("2026-11-01 00:00").AddDate(0, 0, keepDays+2), IP: "203.0.113.10", Host: "shop.example", Category: "XSS"})
	r.Flush()
	if _, err := os.Stat(filepath.Join(dir, "tally", "2026-11-01.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a pruned day must lose its file")
	}
}
