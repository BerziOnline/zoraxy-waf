package limitstats

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPathsExactRawAndIDOnly(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"/", "/"}, {"/api/123", "/api/{id}"}, {"/api/000", "/api/{id}"},
		{"/api/550e8400-e29b-41d4-a716-446655440000", "/api/{id}"},
		{"/api/abcdef0123456789", "/api/{id}"}, {"/api/AbCdEfGhIj0123456789", "/api/{id}"},
		{"/api/abcdef012345678", "/api/abcdef012345678"}, {"/api/AbCdEfGhIj012345678", "/api/AbCdEfGhIj012345678"},
		{"/a//b/", "/a//b/"}, {"/a/%31", "/a/%31"}, {"/a/%2f", "/a/%2f"},
		{"/a?token=DO_NOT_KEEP", "/a"}, {"/A/B", "/A/B"},
	}
	for _, c := range cases {
		if got := Normalise(c.raw); got != c.want {
			t.Errorf("Normalise(%q)=%q want %q", c.raw, got, c.want)
		}
	}
	for _, p := range []string{"", "relative", "https://a/x", "//host/x", "/a#frag", "/a\n", "/a\\b", "/bad%", "/bad%GG", "/a/../b", "/a/./b", "/a/*", "/a/{other}", "/a/part{id}", "/" + strings.Repeat("x", 2048), "/a/\xff"} {
		if Normalise(p) != "" || ValidPath(p) {
			t.Errorf("invalid path accepted: %q", p)
		}
	}
	if ValidPath("/a?secret=x") || !ValidPath("/api/{id}") {
		t.Fatal("pattern validation")
	}
	for _, c := range []struct {
		pattern, path string
		want          bool
	}{
		{"/api/{id}", "/api/42", true}, {"/api/{id}", "/api/slug", false},
		{"/api/{id}", "/api/%34%32", false}, {"/api/{id}", "/api/{id}", false},
		{"/api/42", "/api/43", false}, {"/a/%2f", "/a/%2F", false},
		{"/a", "/a?secret=x", true}, {"/a", "/a/", false}, {"/a/*", "/a/x", false},
		{"/a", "/a#fragment", false}, {"/api/{id}", "/api/42/extra", false},
	} {
		if got := Match(c.pattern, c.path); got != c.want {
			t.Errorf("Match(%q,%q)=%v", c.pattern, c.path, got)
		}
	}
}

func TestObservePreviousMaximaSnapshotAndRestart(t *testing.T) {
	s := New()
	now := time.Now().UTC()
	if p, ok := s.Observe("app.example", "POST", "/api/123?secret=x", 2, 3, 100, "json", now); ok || p.Samples != 0 {
		t.Fatal(p, ok)
	}
	p, ok := s.Observe("app.example", "POST", "/api/456", 1, 7, 50, "form", now.Add(time.Second))
	if !ok || p.URLFields != 2 || p.BodyFields != 3 || p.BodyBytes != 100 || p.Samples != 1 {
		t.Fatalf("previous=%+v %v", p, ok)
	}
	got, ok := s.Lookup("app.example", "POST", "/api/789")
	if !ok || got.Path != "/api/{id}" || got.URLFields != 2 || got.BodyFields != 7 || got.BodyBytes != 100 || got.Samples != 2 || got.ContentClass != "mixed" || !got.LastSeen.Equal(now.Add(time.Second)) {
		t.Fatalf("lookup=%+v %v", got, ok)
	}
	s.Observe("app.example", "POST", "/api/321", 0, 0, 0, "json", now.Add(-time.Hour))
	got, _ = s.Lookup("app.example", "POST", "/api/123")
	if got.LastSeen.Before(now) {
		t.Fatal("last seen regressed")
	}
	snap := s.Snapshot()
	if snap.Since.IsZero() || len(snap.Observations) != 1 || snap.Evictions != 0 {
		t.Fatal(snap)
	}
	snap.Observations[0].Host = "mutated"
	got, _ = s.Lookup("app.example", "POST", "/api/123")
	if got.Host != "app.example" {
		t.Fatal("snapshot aliases store")
	}
	b, err := json.Marshal(s.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]json.RawMessage
	if err = json.Unmarshal(b, &obj); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"since", "observations", "evictions"} {
		if obj[key] == nil {
			t.Fatal("missing JSON key", key)
		}
	}
	var rows []map[string]json.RawMessage
	if err = json.Unmarshal(obj["observations"], &rows); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"host", "method", "path", "url_fields", "body_fields", "body_bytes", "content_class", "samples", "last_seen"} {
		if rows[0][key] == nil {
			t.Fatal("missing observation key", key)
		}
	}
	if len(New().Snapshot().Observations) != 0 {
		t.Fatal("restart did not reset memory-only stats")
	}
}

func TestStoreCapsDeterministicLRULookupDoesNotTouch(t *testing.T) {
	now := time.Now()
	s := New()
	for i := 0; i < 200; i++ {
		s.Observe("a.example", "GET", fmt.Sprintf("/path-%d", i), 1, 1, 1, "json", now)
	}
	s.Lookup("a.example", "GET", "/path-0") // MUST NOT keep oldest alive
	s.Observe("a.example", "GET", "/path-1", 1, 1, 1, "json", now)
	s.Observe("a.example", "GET", "/new", 1, 1, 1, "json", now)
	if _, ok := s.Lookup("a.example", "GET", "/path-0"); ok {
		t.Fatal("lookup touched LRU")
	}
	if _, ok := s.Lookup("a.example", "GET", "/path-1"); !ok {
		t.Fatal("observe did not touch LRU")
	}
	if snap := s.Snapshot(); len(snap.Observations) != 200 || snap.Evictions != 1 {
		t.Fatal(len(snap.Observations), snap.Evictions)
	}
	s = New()
	for i := 0; i < 5000; i++ {
		s.Observe(fmt.Sprintf("h%d.example", i), "GET", "/x", 1, 1, 1, "json", now)
	}
	s.Observe("h1.example", "GET", "/x", 1, 1, 1, "json", now)
	s.Observe("new.example", "GET", "/x", 1, 1, 1, "json", now)
	if _, ok := s.Lookup("h0.example", "GET", "/x"); ok {
		t.Fatal("global oldest survived")
	}
	if snap := s.Snapshot(); len(snap.Observations) != 5000 || snap.Evictions != 1 {
		t.Fatal(len(snap.Observations), snap.Evictions)
	}
	// Snapshots are stable independent of map iteration order.
	a, _ := json.Marshal(s.Snapshot())
	b, _ := json.Marshal(s.Snapshot())
	if string(a) != string(b) {
		t.Fatal("unstable snapshot")
	}
}

func TestStoreRejectsUnboundedMetadataClampsCounts(t *testing.T) {
	s := New()
	now := time.Now()
	for _, v := range []struct{ h, m, p, c string }{
		{strings.Repeat("a", 254), "GET", "/x", "json"}, {"a.example", strings.Repeat("G", 33), "/x", "json"},
		{"a.example", "GET", "/" + strings.Repeat("x", 2048), "json"}, {"a.example", "GET", "/x", strings.Repeat("c", 33)},
		{"bad\n.example", "GET", "/x", "json"}, {"a.example", "GET\n", "/x", "json"}, {"a.example", "GET", "/x", "raw-secret"},
	} {
		s.Observe(v.h, v.m, v.p, 1, 1, 1, v.c, now)
	}
	if len(s.Snapshot().Observations) != 0 {
		t.Fatal("invalid metadata retained")
	}
	huge := int(^uint(0) >> 1)
	s.Observe("a.example", "GET", "/x", huge, -1, huge, "json", now)
	got, _ := s.Lookup("a.example", "GET", "/x")
	if got.URLFields != 2147483647 || got.BodyFields != 0 || got.BodyBytes != 2147483647 {
		t.Fatal(got)
	}
	for _, c := range []struct{ n, want int }{{-1, 0}, {0, 0}, {1, 100}, {66, 100}, {67, 200}, {100, 200}, {200, 300}, {6666, 10000}, {huge, 10000}} {
		if got := Proposal(c.n); got != c.want {
			t.Errorf("Proposal(%d)=%d want %d", c.n, got, c.want)
		}
	}
}

func TestConcurrentStore(t *testing.T) {
	s := New()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 400; j++ {
				s.Observe("a.example", "POST", fmt.Sprintf("/path-%d", j), i, j, j, "json", time.Now())
				s.Lookup("a.example", "POST", "/path-1")
				s.Snapshot()
			}
		}(i)
	}
	wg.Wait()
	if len(s.Snapshot().Observations) != 200 {
		t.Fatal("cap under concurrency")
	}
}
