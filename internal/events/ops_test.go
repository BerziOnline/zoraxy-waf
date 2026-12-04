package events

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/engine"
)

func TestOpsCacheRefresh(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "events.jsonl")
	write := func(ids ...string) {
		var b bytes.Buffer
		for _, id := range ids {
			json.NewEncoder(&b).Encode(Event{ID: id, Time: time.Unix(1, 0), Host: "h"})
		}
		if err := os.WriteFile(name, b.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("old")
	s := NewStore(dir, 2, 1024, 1)
	defer s.Close()
	f := Filter{Host: "h", Limit: 200}
	if len(s.List(f)) != 1 || len(s.List(f)) != 1 {
		t.Fatal("initial cache")
	}
	if err := os.Rename(name, name+".1"); err != nil {
		t.Fatal(err)
	}
	write("old", "new")
	got := s.List(f)
	if len(got) != 2 || got[0].ID != "new" {
		t.Fatalf("rotation/dedup/order %+v", got)
	}
	if err := os.Remove(name + ".1"); err != nil {
		t.Fatal(err)
	}
	write("last")
	got = s.List(f)
	if len(got) != 1 || got[0].ID != "last" {
		t.Fatalf("retention/replacement %+v", got)
	}
}

func TestOpsStoredRestart(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir, 2, 1800, 3)
	for i := 0; i < 8; i++ {
		s.Add(Event{ID: fmt.Sprint(i), Time: time.Unix(int64(i), 0), Host: "photo.example", Method: "POST", Path: "/api/items/123/token", Matches: []engine.Match{{RuleID: 920420}}})
	}
	s.Close()
	s = NewStore(dir, 2, 1800, 3)
	defer s.Close()
	if got := s.List(Filter{Host: "photo.example"}); len(got) != 8 {
		t.Fatalf("restart lost stored events: %d", len(got))
	}
	if _, ok := s.Get("0"); !ok {
		t.Fatal("stored detail missing")
	}
	var b bytes.Buffer
	if err := s.Export(&b, Filter{}); err != nil || bytes.Count(b.Bytes(), []byte{'\n'}) != 8 {
		t.Fatal("stored export missing", err, b.String())
	}
	s.Add(Event{ID: "tail", Time: time.Unix(9, 0), Host: "photo.example"})
	got := s.List(Filter{})
	if len(got) != 9 || got[0].ID != "tail" {
		t.Fatalf("tail merge: %+v", got)
	}
}

// Full retained store: three rotations plus current, each at least 10 MiB.
func TestOpsFullStoreCost(t *testing.T) {
	if os.Getenv("OPS_MEASURE") == "" {
		t.Skip("measurement opt-in")
	}
	dir := t.TempDir()
	n := 0
	for i := 0; i < 4; i++ {
		name := "events.jsonl"
		if i > 0 {
			name += fmt.Sprintf(".%d", i)
		}
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		size := 0
		for size < 10<<20 {
			b, _ := json.Marshal(Event{ID: fmt.Sprint(n), Time: time.Unix(int64(n), 0), Host: "photo.example", Method: "GET", Path: "/static/chunk.js", UserAgent: strings.Repeat("x", 700)})
			b = append(b, '\n')
			k, e := f.Write(b)
			if e != nil {
				t.Fatal(e)
			}
			size += k
			n++
		}
		f.Close()
	}
	s := NewStore(dir, 20, 10<<20, 3)
	defer s.Close()
	f := Filter{Host: "photo.example", Text: "chunk", Limit: 200}
	start := time.Now()
	s.List(f)
	cold := time.Since(start)
	start = time.Now()
	for i := 0; i < 20; i++ {
		s.List(f)
	}
	t.Logf("events=%d cold=%s refresh_mean=%s", n, cold, time.Since(start)/20)
}
