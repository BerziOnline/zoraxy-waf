package events

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGetPreservesQuery(t *testing.T) {
	s := newStore(t.TempDir(), 2, 1<<20, 2, 1, false)
	var b strings.Builder
	for i := 0; i < 501; i++ {
		line, _ := json.Marshal(Event{ID: fmt.Sprint(i), Host: "shop.example", Time: time.Unix(int64(i), 0)})
		b.Write(line)
		b.WriteByte('\n')
	}
	os.WriteFile(filepath.Join(s.dir, fileName), []byte(b.String()), 0600)
	s.List(Filter{Host: "shop.example", Limit: 200})
	q := s.queryCache
	if _, ok := s.Get("0"); !ok {
		t.Fatal("Get capped")
	}
	if q != s.queryCache {
		t.Fatal("Get replaced filtered query cache")
	}
}
func TestPreviewCountsOnlyOlderLimitEventsBeyondItsWindow(t *testing.T) {
	s := newStore(t.TempDir(), 2, 1<<24, 2, 1, false)
	defer s.Close()
	var b strings.Builder
	enc := json.NewEncoder(&b)
	for i := 0; i < 5008; i++ {
		ev := Event{ID: fmt.Sprint(i), Host: "app.example", Time: time.Unix(int64(i), 0), Action: ActionOversize}
		if i == 5007 {
			ev.Action = "allowed"
		}
		if err := enc.Encode(ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(s.dir, fileName), []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}
	rows, omitted := s.NewestSizeAndFieldEvents(5000)
	if len(rows) != 5000 || omitted != 7 || rows[0].ID != "5006" || rows[len(rows)-1].ID != "7" {
		t.Fatalf("rows=%d omitted=%d", len(rows), omitted)
	}
}
func TestLegacyKinds(t *testing.T) {
	for _, c := range []struct{ partial, kind string }{{"", "body"}, {PartialBody, "body"}, {PartialUpload, "body"}, {PartialFields, "fields"}} {
		ev := Event{Action: ActionOversize, Partial: c.partial}
		if !(Filter{Action: "limit", LimitKind: c.kind}).match(&ev) {
			t.Errorf("legacy %q missing from %s finding", c.partial, c.kind)
		}
	}
}
func TestWriterHonorsReadLock(t *testing.T) {
	s := NewStore(t.TempDir(), 2, 100000, 2)
	defer s.Close()
	s.diskMu.Lock()
	s.Add(Event{ID: "locked"})
	time.Sleep(50 * time.Millisecond)
	written := s.Stats().Written
	s.diskMu.Unlock()
	if written != 0 {
		t.Fatal("writer published bytes while List holds disk lock")
	}
}
func TestBoundedLine(t *testing.T) {
	s := newStore(t.TempDir(), 2, 32<<20, 1, 1, false)
	os.WriteFile(filepath.Join(s.dir, fileName), []byte(strings.Repeat("x", 8<<20)+"\n{\"id\":\"after\"}\n"), 0600)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	rows := s.List(Filter{})
	runtime.ReadMemStats(&after)
	if len(rows) != 1 || rows[0].ID != "after" {
		t.Fatalf("resync: %+v", rows)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 4<<20 {
		t.Fatalf("unbounded line allocated %d bytes", n)
	}
}
func TestConcurrentRotation(t *testing.T) {
	const n = 160
	s := newStore(t.TempDir(), 4, 2048, 160, 512, true)
	var wg sync.WaitGroup
	done := make(chan struct{})
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				// Written before the snapshot must be visible (retention exceeds the run).
				stored := int(s.Stats().Written)
				rows := s.List(Filter{Host: "shop.example"})
				seen := map[string]bool{}
				for _, ev := range rows {
					if seen[ev.ID] || ev.Path != "/complete" {
						t.Errorf("duplicate or partial event %+v", ev)
					}
					seen[ev.ID] = true
				}
				for i := 0; i < stored; i++ {
					if !seen[fmt.Sprint(i)] {
						t.Errorf("stored event %d missing", i)
						return
					}
				}
			}
		}()
	}
	for i := 0; i < n; i++ {
		s.Add(Event{ID: fmt.Sprint(i), Host: "shop.example", Path: "/complete", Time: time.Unix(int64(i), 0)})
	}
	s.Close()
	close(done)
	wg.Wait()
	rows := s.List(Filter{})
	if len(rows) != n || s.Stats().Written != n || s.Stats().Dropped != 0 {
		t.Fatalf("rows=%d stats=%+v", len(rows), s.Stats())
	}
	s.mu.Lock()
	s.next = 0
	s.full = false
	s.mu.Unlock()
	if rows = s.List(Filter{Host: "shop.example"}); len(rows) != n {
		t.Fatalf("disk-only rows=%d", len(rows))
	}
	t.Logf("stored=%d unique=%d dropped=%d; concurrent readers=3; rotation bytes=2048", s.Stats().Written, len(rows), s.Stats().Dropped)
}
