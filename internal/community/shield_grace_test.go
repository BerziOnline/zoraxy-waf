package community

import (
	"testing"
	"time"
)

func TestEachExceptionGraceAndNotice(t *testing.T) {
	q, server, path := queueTest(t, nil)
	clock := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	q.now = func() time.Time { return clock }
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	if err := q.Reconcile(nil); err != nil {
		t.Fatal(err)
	}
	q.DismissNotice()
	clock = time.Date(2026, 11, 22, 2, 30, 0, 0, time.UTC)
	candidates := []ShieldCandidate{{ID: "new", Proposal: sample()}}
	if err := q.Reconcile(candidates); err != nil {
		t.Fatal(err)
	}
	notice, entries := q.ShieldStatus()
	if !notice {
		t.Error("waiting patterns must restore overview notice")
	}
	want := firstShieldNight(clock).Unix()
	if entries[0].Next < want {
		t.Errorf("new exception sent too early: %d < %d", entries[0].Next, want)
	}
	q.Close()
	q, err := OpenQueue(path, server.URL+"/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	q.now = func() time.Time { return clock }
	if err = q.StartShield(); err != nil {
		t.Fatal(err)
	}
	if shieldEntries(q)[0].Next < want {
		t.Error("grace lost on restart")
	}
	clock = clock.Add(24 * time.Hour)
	candidates[0].Proposal.ProfileVersion++
	if err = q.Reconcile(candidates); err != nil {
		t.Fatal(err)
	}
	if shieldEntries(q)[0].Next < firstShieldNight(clock).Unix() {
		t.Error("edit did not restart grace")
	}
	clock = clock.Add(24 * time.Hour)
	candidates[0].Revision = "local-only-edit-same-sanitized-body"
	if err = q.Reconcile(candidates); err != nil {
		t.Fatal(err)
	}
	if shieldEntries(q)[0].Next < firstShieldNight(clock).Unix() {
		t.Error("same-wire edit did not restart grace")
	}
	before := shieldEntries(q)[0].Next
	clock = clock.Add(time.Hour)
	if err = q.Reconcile(candidates); err != nil {
		t.Fatal(err)
	}
	if shieldEntries(q)[0].Next != before {
		t.Error("unchanged reconciliation restarted grace")
	}
}
