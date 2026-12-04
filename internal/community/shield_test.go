package community

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func shieldEntries(q *Queue) []QueueEntry { _, entries := q.ShieldStatus(); return entries }

func TestShieldDefaultUpgradePauseResume(t *testing.T) {
	q, server, path := queueTest(t, nil)
	// The legacy disabled state must migrate ON exactly once.
	if err := q.SetOptIn(false); err != nil {
		t.Fatal(err)
	}
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	if !q.Enabled() {
		t.Fatal("fresh/upgrade Shield must default ON")
	}
	if err := q.Reconcile([]ShieldCandidate{{ID: "one", Proposal: sample()}}); err != nil {
		t.Fatal(err)
	}
	if len(shieldEntries(q)) != 1 {
		t.Fatal("backfill missing")
	}
	if err := q.SetOptIn(false); err != nil {
		t.Fatal(err)
	}
	if len(shieldEntries(q)) != 1 {
		t.Fatal("pause deleted local queue")
	}
	if ok, _ := q.SendOne(context.Background()); ok {
		t.Fatal("paused send")
	}
	q.Close()
	reopened, err := OpenQueue(path, server.URL+"/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err := reopened.StartShield(); err != nil {
		t.Fatal(err)
	}
	if reopened.Enabled() || len(shieldEntries(reopened)) != 1 {
		t.Fatal("upgrade repeated or pause lost")
	}
	if err := reopened.SetOptIn(true); err != nil {
		t.Fatal(err)
	}
	if !reopened.Enabled() {
		t.Fatal("resume")
	}
}

func TestShieldWindowJitterCapSpacingAndRetry(t *testing.T) {
	for _, code := range []int{202, 429, 503} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			var calls []time.Time
			clock := time.Date(2026, 11, 18, 12, 0, 0, 0, time.FixedZone("local", 3600))
			q, _, _ := queueTest(t, func(w http.ResponseWriter, r *http.Request) {
				calls = append(calls, clock)
				b, _ := io.ReadAll(r.Body)
				p, err := ParseProposal(b)
				if err != nil {
					t.Error(err)
				}
				_, fp, _ := Preview(p)
				if code == 202 {
					receipt(w, fp)
				} else {
					w.Header().Set("Retry-After", "120")
					w.WriteHeader(code)
				}
			})
			q.now = func() time.Time { return clock }
			if err := q.StartShield(); err != nil {
				t.Fatal(err)
			}
			candidates := []ShieldCandidate{}
			for i := 0; i < 35; i++ {
				p := sample()
				p.ProfileVersion = i
				candidates = append(candidates, ShieldCandidate{ID: fmt.Sprint(i), Proposal: p})
			}
			if err := q.Reconcile(candidates); err != nil {
				t.Fatal(err)
			}
			first := shieldEntries(q)[0].Next
			if at := time.Unix(first, 0).In(clock.Location()); at.Hour() < 2 || at.Hour() >= 4 || !at.After(clock) {
				t.Fatalf("jitter outside next local window: %s", at)
			}
			if ok, _ := q.SendOne(context.Background()); ok || len(calls) > 0 {
				t.Fatal("daytime send")
			}
			clock = time.Unix(first, 0).In(clock.Location())
			for i := 0; i < 800; i++ {
				_, err := q.SendOne(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				clock = clock.Add(10 * time.Second)
			}
			if code == 202 && len(calls) != 30 {
				t.Fatalf("night cap: %d", len(calls))
			}
			for i, at := range calls {
				if at.Hour() < 2 || at.Hour() >= 4 {
					t.Fatal("outside window", at)
				}
				if i > 0 && at.Sub(calls[i-1]) < 10*time.Second {
					t.Fatal("spacing")
				}
				if code != 202 && i > 0 && at.Sub(calls[i-1]) < 120*time.Second {
					t.Fatal("retry-after ignored")
				}
			}
			if len(calls) == 0 {
				t.Fatal("never sent")
			}
		})
	}
}

func TestShieldRecomputeDeleteExcludeAndBytes(t *testing.T) {
	q, _, _ := queueTest(t, nil)
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	p := sample()
	c := []ShieldCandidate{{ID: "one", Proposal: p}, {ID: "unknown", Reason: "app not recognised"}}
	if err := q.Reconcile(c); err != nil {
		t.Fatal(err)
	}
	before, _, _ := Preview(p)
	after, _, _ := Preview(shieldEntries(q)[0].Proposal)
	if string(before) != string(after) {
		t.Fatal("proposal bytes changed")
	}
	if shieldEntries(q)[1].Reason != "app not recognised" {
		t.Fatal("unknown app")
	}
	if err := q.Choose("one", ShieldChoice{Excluded: true}); err != nil {
		t.Fatal(err)
	}
	if err := q.Reconcile(c); err != nil {
		t.Fatal(err)
	}
	if !shieldEntries(q)[0].Excluded {
		t.Fatal("exclude lost")
	}
	if err := q.Choose("one", ShieldChoice{}); err != nil {
		t.Fatal(err)
	}
	p.Path = "/api/changed"
	c[0].Proposal = p
	if err := q.Reconcile(c); err != nil {
		t.Fatal(err)
	}
	if shieldEntries(q)[0].Proposal.Path != p.Path {
		t.Fatal("edit stale")
	}
	if err := q.Reconcile(c[1:]); err != nil {
		t.Fatal(err)
	}
	if len(shieldEntries(q)) != 1 || shieldEntries(q)[0].ExceptionID != "unknown" {
		t.Fatal("delete stale")
	}
}

func TestShieldFreshDefault(t *testing.T) {
	q, err := OpenQueue(filepath.Join(t.TempDir(), "queue.json"), "https://broker.invalid/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	if !q.Enabled() {
		t.Fatal("fresh default OFF")
	}
}
