package history

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func clock(t *time.Time) func() time.Time { return func() time.Time { return *t } }

func TestWindowsAndCharts(t *testing.T) {
	loc := time.FixedZone("test", 2*3600)
	now := time.Date(2026, 10, 9, 10, 30, 0, 0, loc)
	dir := t.TempDir()
	s := New(dir, clock(&now))
	// Three attacks this hour, one allowed yesterday 23:00, one blocked 8 days ago.
	s.Record("blocked")
	s.Record("would_block")
	s.Record("blocked")
	past := time.Date(2026, 10, 8, 23, 10, 0, 0, loc)
	s.now = clock(&past)
	s.Record("allowed")
	old := now.AddDate(0, 0, -8)
	s.now = clock(&old)
	s.Record("blocked")
	s.now = clock(&now)
	sum := s.Summary(loc)
	if sum.Today.Attacks() != 3 || sum.Today.Allowed != 0 {
		t.Fatalf("today %+v", sum.Today)
	}
	if sum.Yesterday.Allowed != 1 || sum.Yesterday.Attacks() != 0 {
		t.Fatalf("yesterday %+v", sum.Yesterday)
	}
	if sum.H24.Total() != 4 || sum.D7.Total() != 4 || sum.D30.Total() != 5 {
		t.Fatalf("h24 %d d7 %d d30 %d", sum.H24.Total(), sum.D7.Total(), sum.D30.Total())
	}
	if len(sum.Hours) != 24 || len(sum.Days) != 30 {
		t.Fatalf("series %d/%d", len(sum.Hours), len(sum.Days))
	}
	if sum.Hours[23].Attacks() != 3 || sum.Hours[12].Allowed != 1 { // 23:00 yesterday = 11 h before 10:00 = index 23-11
		t.Fatalf("hours %+v %+v", sum.Hours[23], sum.Hours[12])
	}
	if sum.Days[29].Attacks() != 3 || sum.Days[28].Allowed != 1 || sum.Days[21].Blocked != 1 {
		t.Fatalf("days %+v %+v %+v", sum.Days[29], sum.Days[28], sum.Days[21])
	}
	if sum.DaysKnown != 7 { // the first day was on record from 10:30 only

		t.Fatalf("days known %d", sum.DaysKnown)
	}
}

func TestPersistAndPrune(t *testing.T) {
	loc := time.UTC
	now := time.Date(2026, 10, 9, 10, 0, 0, 0, loc)
	dir := t.TempDir()
	s := New(dir, clock(&now))
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, fileName)); err == nil {
		t.Fatal("empty store must not write a file")
	}
	s.Record("blocked")
	ancient := now.AddDate(0, 0, -40)
	s.now = clock(&ancient)
	s.Record("allowed")
	s.now = clock(&now)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, fileName+".tmp")); err == nil {
		t.Fatal("temp file left behind")
	}
	again := New(dir, clock(&now))
	sum := again.Summary(loc)
	if sum.D30.Blocked != 1 {
		t.Fatalf("reload lost data: %+v", sum.D30)
	}
	again.mu.Lock()
	n := len(again.buckets)
	again.mu.Unlock()
	if n != 1 {
		t.Fatalf("40-day-old bucket must be pruned, have %d buckets", n)
	}
	if err := os.WriteFile(filepath.Join(dir, fileName), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if New(dir, clock(&now)).Summary(loc).D30.Total() != 0 {
		t.Fatal("broken file must start empty, not fail")
	}
}

func TestUnknownActionIgnored(t *testing.T) {
	now := time.Now()
	s := New(t.TempDir(), clock(&now))
	s.Record("nonsense")
	if s.Summary(time.UTC).H24.Total() != 0 || s.dirty {
		t.Fatal("unknown action must not count or dirty the store")
	}
}

func TestPartialPerHost(t *testing.T) {
	loc := time.UTC
	now := time.Date(2026, 11, 13, 10, 30, 0, 0, loc)
	dir := t.TempDir()
	s := New(dir, clock(&now))
	s.RecordPartial("a.example", "fields")
	s.RecordPartial("a.example", "body")
	s.RecordPartial("a.example", "body")
	s.RecordPartial("b.example", "upload")
	s.RecordPartial("b.example", "nonsense") // ignored
	old := now.Add(-30 * time.Hour)
	s.now = clock(&old)
	s.RecordPartial("a.example", "fields") // outside the last 24 hours
	s.now = clock(&now)
	want := []HostPartial{{Host: "a.example", Partial: Partial{Fields: 1, Body: 2}}, {Host: "b.example", Partial: Partial{Upload: 1}}}
	check := func(got []HostPartial, what string) {
		t.Helper()
		if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("%s: %+v, want %+v", what, got, want)
		}
	}
	check(s.Summary(loc).PartialH24, "summary")
	// The same requests in the hourly totals, which are not decisions of their own.
	if h := s.Summary(loc).H24; h.Partial != 4 || h.Total() != 0 || h.NotFullyInspected() != 4 {
		t.Fatalf("totals: %+v", h)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	check(New(dir, clock(&now)).Summary(loc).PartialH24, "after a restart")
	if h := New(dir, clock(&now)).Summary(loc).H24; h.Partial != 4 {
		t.Fatalf("totals after a restart: %+v", h)
	}
	// Host names come from requests: an hour keeps a bounded number of them.
	for i := 0; i < MaxPartialHosts+20; i++ {
		s.RecordPartial(fmt.Sprintf("h%d.example", i), "body")
	}
	got := s.PartialWindow(now, now.Add(time.Hour))
	var other, total uint64
	for _, p := range got {
		total += p.Fields + p.Body + p.Upload
		if p.Host == "" {
			other = p.Body
		}
	}
	if len(got) > MaxPartialHosts+1 || other == 0 || total != uint64(4+MaxPartialHosts+20) {
		t.Fatalf("hosts %d, other %d, total %d", len(got), other, total)
	}
	// Old hours are pruned with the counts.
	later := now.AddDate(0, 0, 40)
	s.now = clock(&later)
	s.Record("allowed")
	if n := len(s.PartialWindow(now.Add(-48*time.Hour), later)); n != 0 {
		t.Fatalf("pruned hours must be gone: %d", n)
	}
}

// A history that cannot be read is kept aside, never overwritten by the next
// flush; an unknown kind of partial inspection leaves no trace.
func TestUnreadableHistoryIsKept(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	path := filepath.Join(dir, "history.json")
	old := []byte(`{"version":1,"hours":[{"t":1,"allowed":5,"partial":{"shop.example":{"fields":3}}}]}`)
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(dir, clock)
	s.Record("allowed")
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(path + ".unreadable-*")
	if err != nil || len(files) != 1 {
		t.Fatalf("expected one preserved file: %v %v", files, err)
	}
	kept, err := os.ReadFile(files[0])
	if err != nil || string(kept) != string(old) {
		t.Fatalf("the unreadable history must be kept unchanged: %v %q", err, kept)
	}
	s.RecordPartial("shop.example", "something")
	if got := s.PartialWindow(now.Add(-time.Hour), now.Add(time.Hour)); len(got) != 0 || s.Window(now.Add(-time.Hour), now.Add(time.Hour)).Partial != 0 {
		t.Fatalf("an unknown kind must not be counted or leave a host entry: %+v", got)
	}
}
