package community

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestShieldSeparateStateGraceAndBoundedTransport(t *testing.T) {
	q, _, path := queueTest(t, nil)
	clock := time.Date(2026, 11, 18, 21, 0, 0, 0, time.UTC)
	q.now = func() time.Time { return clock }
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	list := []ShieldCandidate{}
	for i := 0; i < 1000; i++ {
		p := sample()
		p.ProfileVersion = i
		list = append(list, ShieldCandidate{ID: fmt.Sprint(i), Proposal: p})
	}
	if err := q.Reconcile(list); err != nil {
		t.Fatal(err)
	}
	_, entries := q.ShieldStatus()
	if len(entries) != 1000 {
		t.Fatalf("lost backlog %d", len(entries))
	}
	if len(q.Entries()) > 128 {
		t.Errorf("exception state is still the bounded transport queue: %d", len(q.Entries()))
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), "shield-state.json")); err != nil {
		t.Error("separate per-exception state missing", err)
	}
	at := time.Unix(entries[0].Next, 0)
	start := time.Date(at.Year(), at.Month(), at.Day(), 2, 0, 0, 0, at.Location())
	if start.Before(clock.Add(12 * time.Hour)) {
		t.Error("first window starts before 12-hour review period", start)
	}
}

func TestShieldUTCcapAcrossLocalMidnight(t *testing.T) {
	clock := time.Date(2026, 11, 18, 12, 0, 0, 0, time.FixedZone("half-zone", 3*3600+1800))
	counts := map[string]int{}
	q, _, _ := queueTest(t, func(w http.ResponseWriter, r *http.Request) {
		counts[clock.UTC().Format("2006-01-02")]++
		b, _ := io.ReadAll(r.Body)
		p, _ := ParseProposal(b)
		_, fp, _ := Preview(p)
		receipt(w, fp)
	})
	q.now = func() time.Time { return clock }
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	list := []ShieldCandidate{}
	for i := 0; i < 180; i++ {
		p := sample()
		p.ProfileVersion = i
		list = append(list, ShieldCandidate{ID: fmt.Sprint(i), Proposal: p})
	}
	if err := q.Reconcile(list); err != nil {
		t.Fatal(err)
	}
	// Four successive local windows, sampled at 10 s, straddle UTC midnight.
	for day := 0; day < 4; day++ {
		clock = time.Date(2026, 11, 19+day, 2, 0, 0, 0, clock.Location())
		for i := 0; i < 720; i++ {
			if _, err := q.SendOne(context.Background()); err != nil {
				t.Fatal(err)
			}
			clock = clock.Add(10 * time.Second)
		}
	}
	total := 0
	for date, n := range counts {
		total += n
		if n > 30 {
			t.Errorf("%s sent %d, UTC cap is 30", date, n)
		}
	}
	if total == 0 {
		t.Fatal("vacuous sender")
	}
}

func TestShieldExcludedSurvivesEditRestart(t *testing.T) {
	q, server, path := queueTest(t, nil)
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	p := sample()
	items := []ShieldCandidate{{ID: "one", Proposal: p}}
	if err := q.Reconcile(items); err != nil {
		t.Fatal(err)
	}
	if err := q.Choose("one", ShieldChoice{Excluded: true, Service: "mattermost"}); err != nil {
		t.Fatal(err)
	}
	p.Path = "/api/changed"
	items[0].Proposal = p
	if err := q.Reconcile(items); err != nil {
		t.Fatal(err)
	}
	q.Close()
	next, err := OpenQueue(path, server.URL+"/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.StartShield(); err != nil {
		t.Fatal(err)
	}
	if err := next.Reconcile(items); err != nil {
		t.Fatal(err)
	}
	_, entries := next.ShieldStatus()
	if len(entries) != 1 || !entries[0].Excluded || next.Choices()["one"].Service != "mattermost" {
		t.Fatal("choice lost", entries)
	}
	if err := next.Choose("one", ShieldChoice{Service: "mattermost"}); err != nil {
		t.Fatal(err)
	}
	_, entries = next.ShieldStatus()
	if entries[0].Excluded {
		t.Fatal("Share again did not reverse exclusion")
	}
}

func TestShieldDisclosureAndFixtureNotTemplate(t *testing.T) {
	raw, err := os.ReadFile("../admin/web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	var matches []string
	for _, text := range []string{
		// Compact disclosure: same commitments, shorter rows.
		"Readable names in paths or fields aren't recognised",
		"project maintainer's private GitHub repository",
		"A person reviews every pattern before publication",
		"Rejected: removed from intake; issue closed and emptied",
		"Your server address is seen like any website call",
		"Only a daily-changing code is kept",
		"Request logging is off",
	} {
		if !containsText(string(raw), text) {
			matches = append(matches, text)
		}
	}
	if len(matches) > 0 {
		b, _ := json.Marshal(matches)
		t.Fatal("missing disclosure", string(b))
	}
}
func containsText(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
