package community

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func jsonBody(v any) io.ReadCloser { b, _ := json.Marshal(v); return io.NopCloser(bytes.NewReader(b)) }

func reviewQueue(t *testing.T) *Queue {
	q, _, _ := queueTest(t, nil)
	q.now = func() time.Time { return time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC) }
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	if err := q.Reconcile([]ShieldCandidate{{ID: "one", Proposal: sample()}}); err != nil {
		t.Fatal(err)
	}
	return q
}
func TestFinishMatchesFingerprint(t *testing.T) {
	for _, state := range []string{"sent", "failed"} {
		t.Run(state, func(t *testing.T) {
			q := reviewQueue(t)
			entry := shieldEntries(q)[0]
			entry.State = state
			entry.Attempts = 1
			p := sample()
			p.Path = "/api/edited"
			if err := q.Reconcile([]ShieldCandidate{{ID: "one", Proposal: p}}); err != nil {
				t.Fatal(err)
			}
			q.mu.Lock()
			q.finishShield(entry)
			q.mu.Unlock()
			e := shieldEntries(q)[0]
			if e.State != "pending" || e.Attempts != 0 {
				t.Fatal("old delivery overwrote edited pattern", e)
			}
		})
	}
}
func TestChoicesAndReconcileDuringSend(t *testing.T) {
	q := reviewQueue(t)
	q.sending = true
	if err := q.Choose("one", ShieldChoice{Excluded: true}); err != nil {
		t.Error("choice blocked by I/O", err)
	}
	p := sample()
	p.Path = "/api/edit"
	if err := q.Reconcile([]ShieldCandidate{{ID: "one", Proposal: p}}); err != nil {
		t.Error("reconcile blocked by I/O", err)
	}
	q.sending = false
}
func TestShareReceiptExcluded(t *testing.T) {
	q := reviewQueue(t)
	entry := shieldEntries(q)[0]
	q.mu.Lock()
	q.shield.state.Entries[0].Excluded = true
	q.shield.state.Entries[0].State = "sent"
	q.shield.state.Entries[0].LastSent = entry.Fingerprint
	q.mu.Unlock()
	if err := q.Choose("one", ShieldChoice{}); err != nil {
		t.Fatal("cannot reverse exclusion", err)
	}
	if shieldEntries(q)[0].Excluded {
		t.Fatal("still excluded")
	}
}
func TestInvalidBackfillDoesNotInitialize(t *testing.T) {
	q, _, _ := queueTest(t, nil)
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	if err := q.Reconcile([]ShieldCandidate{{ID: "one"}}); err == nil {
		t.Fatal("invalid fixture accepted")
	}
	if q.shield.state.Initialized || q.shield.state.NotBefore != 0 {
		t.Fatal("failed reconcile mutated initialization")
	}
}
func TestInitializationFailureReleasesStore(t *testing.T) {
	q, _, _ := queueTest(t, nil)
	original := q.store.path
	q.store.path = filepath.Dir(original)
	if err := q.StartShield(); err == nil {
		t.Fatal("expected spool write failure")
	}
	if q.shield != nil {
		t.Error("failed initialization retained shield and lock")
	}
	q.store.path = original
}
func TestLedgerFailureFailsClosedBothStates(t *testing.T) {
	q := reviewQueue(t)
	original := q.shield.store.path
	q.shield.store.path = filepath.Dir(original)
	if err := q.SetOptIn(true); err == nil {
		t.Fatal("expected write failure")
	}
	if q.Enabled() || q.shield.state.Enabled {
		t.Fatal("inconsistent enabled state after failure")
	}
	q.shield.store.path = original
}
func TestReservationFailureDoesNotConsumeTry(t *testing.T) {
	for _, store := range []string{"ledger", "spool"} {
		t.Run(store, func(t *testing.T) {
			q := reviewQueue(t)
			clock := time.Unix(shieldEntries(q)[0].Next, 0).In(time.UTC)
			q.now = func() time.Time { return clock }
			target := q.store
			if store == "ledger" {
				target = q.shield.store
			}
			original := target.path
			target.path = filepath.Dir(original)
			_, err := q.SendOne(context.Background())
			if err == nil {
				t.Fatal("expected write failure")
			}
			target.path = original
			if e := shieldEntries(q)[0]; e.Attempts != 0 || q.shield.state.DayAttempts != 0 {
				t.Fatal("unsent reservation retained", e.Attempts, q.shield.state.DayAttempts)
			}
		})
	}
}
func TestReceiptSurvivesSpoolWriteFailure(t *testing.T) {
	q := reviewQueue(t)
	entry := shieldEntries(q)[0]
	q.client.Transport = clientTransport(func(r *http.Request) (*http.Response, error) {
		// After the pre-I/O reservation succeeded, fail only the spool write.
		q.mu.Lock()
		q.store.path = filepath.Dir(q.store.path)
		q.mu.Unlock()
		return &http.Response{StatusCode: 202, Header: http.Header{}, Body: jsonBody(map[string]string{"schema": "waf-profile-receipt/v1", "fingerprint": entry.Fingerprint})}, nil
	})
	q.now = func() time.Time { return time.Unix(entry.Next, 0).In(time.UTC) }
	ok, err := q.SendOne(context.Background())
	if !ok || err == nil {
		t.Fatal(ok, err)
	}
	raw, e := os.ReadFile(q.shield.store.path)
	if e != nil {
		t.Fatal(e)
	}
	var state shieldState
	if json.Unmarshal(raw, &state) != nil {
		t.Fatal("state decode")
	}
	if state.Entries[0].LastSent != entry.Fingerprint {
		t.Fatal("receipt was not saved independently of spool")
	}
}
func TestExhaustedReservationFinalized(t *testing.T) {
	q := reviewQueue(t)
	q.shield.state.Entries[0].Attempts = 8
	entry := q.shield.state.Entries[0]
	q.now = func() time.Time { return time.Unix(entry.Next, 0).In(time.UTC) }
	if _, err := q.SendOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	e := shieldEntries(q)[0]
	if e.State != "failed" || e.Failure != "Not sent after 8 tries" {
		t.Fatal("crashed eighth reservation not finalized", e)
	}
}
func TestDSTWindowStart(t *testing.T) {
	for _, name := range []string{"America/New_York", "Europe/Berlin"} {
		loc, err := time.LoadLocation(name)
		if err != nil {
			t.Fatal(err)
		}
		day := time.Date(2026, 3, 8, 0, 0, 0, 0, loc)
		if name == "Europe/Berlin" {
			day = time.Date(2026, 3, 29, 0, 0, 0, 0, loc)
		}
		q := reviewQueue(t)
		q.shield.state.NotBefore = 0
		for i := 0; i < 200; i++ {
			if at := shieldNight(day); at.Hour() < 2 || at.Hour() >= 4 {
				t.Fatalf("%s normalized outside window: %s", name, at)
			}
		}
	}
}
func TestToggleSpoolFailureKeepsLedgerDisabled(t *testing.T) {
	q := reviewQueue(t)
	if err := q.SetOptIn(false); err != nil {
		t.Fatal(err)
	}
	original := q.store.path
	q.store.path = filepath.Dir(original)
	if err := q.SetOptIn(true); err == nil {
		t.Fatal("expected spool failure")
	}
	q.store.path = original
	raw, err := os.ReadFile(q.shield.store.path)
	if err != nil {
		t.Fatal(err)
	}
	var state shieldState
	_ = json.Unmarshal(raw, &state)
	if state.Enabled || q.Enabled() || q.shield.state.Enabled {
		t.Fatal("failed enable persisted an ON ledger")
	}
}
func TestReceiptSurvivesMissingSpoolEntry(t *testing.T) {
	q := reviewQueue(t)
	entry := shieldEntries(q)[0]
	q.client.Transport = clientTransport(func(r *http.Request) (*http.Response, error) {
		q.mu.Lock()
		q.state.Entries = []QueueEntry{}
		q.mu.Unlock()
		return &http.Response{StatusCode: 202, Header: http.Header{}, Body: jsonBody(map[string]string{"schema": "waf-profile-receipt/v1", "fingerprint": entry.Fingerprint})}, nil
	})
	q.now = func() time.Time { return time.Unix(entry.Next, 0).In(time.UTC) }
	ok, err := q.SendOne(context.Background())
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	if q.shield.state.Receipts[entry.Fingerprint] == 0 || shieldEntries(q)[0].LastSent != entry.Fingerprint {
		t.Fatal("receipt depended on mutable spool")
	}
}

func TestRetryAfterOnly429And503(t *testing.T) {
	q := reviewQueue(t)
	q.client.Transport = clientTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 500, Header: http.Header{"Retry-After": []string{"7200"}}, Body: jsonBody(map[string]string{})}, nil
	})
	_, retry, _, _ := q.deliver(context.Background(), []byte("{}"), "")
	if retry != 0 {
		t.Fatal("non-429/503 imposed global pause", retry)
	}
}
