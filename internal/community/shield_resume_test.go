package community

import (
	"context"
	"testing"
	"time"
)

func TestResumeGraceAndNotice(t *testing.T) {
	q, server, path := queueTest(t, nil)
	clock := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	q.now = func() time.Time { return clock }
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	q.Reconcile(nil)
	if notice, _ := q.ShieldStatus(); notice {
		t.Error("empty queue must hide notice")
	}
	if err := q.SetOptIn(false); err != nil {
		t.Fatal(err)
	}
	if err := q.Reconcile([]ShieldCandidate{{ID: "one", Proposal: sample()}}); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(72 * time.Hour)
	clock = time.Date(clock.Year(), clock.Month(), clock.Day(), 2, 30, 0, 0, time.UTC)
	if err := q.SetOptIn(true); err != nil {
		t.Fatal(err)
	}
	want := firstShieldNight(clock).Unix()
	if shieldEntries(q)[0].Next < want {
		t.Error("resume sent backlog without 12h grace")
	}
	if ok, _ := q.SendOne(context.Background()); ok {
		t.Error("resume sent immediately")
	}
	q.Close()
	q, err := OpenQueue(path, server.URL+"/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	q.now = func() time.Time { return clock }
	q.StartShield()
	if shieldEntries(q)[0].Next < want {
		t.Error("resume grace lost after restart")
	}
	q.Reconcile(nil)
	if notice, _ := q.ShieldStatus(); notice {
		t.Error("drained queue must hide notice")
	}
}
