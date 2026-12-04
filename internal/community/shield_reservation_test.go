package community

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestManualSubmitRemoved(t *testing.T) {
	for _, file := range []string{"queue.go", "client.go", "../service/community.go", "../admin/community.go"} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "func (q *Queue) Enqueue(") || strings.Contains(string(b), "func (c *Client) Enqueue(") || strings.Contains(string(b), "SubmitShare(") || strings.Contains(string(b), "/ui/api/community/submit") {
			t.Errorf("manual submission still reachable in %s", file)
		}
	}
}
func TestLocalCancelRestoresReservation(t *testing.T) {
	q := reviewQueue(t)
	entry := q.shield.state.Entries[0]
	q.now = func() time.Time { return time.Unix(entry.Next, 0).UTC() }
	q.client.Transport = clientTransport(func(r *http.Request) (*http.Response, error) {
		if err := q.SetOptIn(false); err != nil {
			t.Error(err)
		}
		return nil, r.Context().Err()
	})
	for i := 0; i < 8; i++ {
		if err := q.SetOptIn(true); err != nil {
			t.Fatal(err)
		}
		// Re-enable intentionally starts a new grace. Test cancellation at the
		// newly scheduled slot, not the obsolete pre-pause timestamp.
		entry = q.shield.state.Entries[0]
		q.now = func() time.Time { return time.Unix(entry.Next, 0).UTC() }
		if ok, err := q.SendOne(context.Background()); ok || err != nil {
			t.Fatal(ok, err)
		}
		got := q.shield.state.Entries[0]
		if got.Attempts != entry.Attempts || got.Next != entry.Next || q.shield.state.DayAttempts != 0 || q.shield.state.LastAttempt != 0 {
			t.Fatalf("local OFF consumed reservation: %+v budget=%d last=%d", got, q.shield.state.DayAttempts, q.shield.state.LastAttempt)
		}
	}
}
func TestCancellationPreservesConcurrentEdit(t *testing.T) {
	q := reviewQueue(t)
	before := q.shield.state.Entries[0]
	q.now = func() time.Time { return time.Unix(before.Next, 0).UTC() }
	q.client.Transport = clientTransport(func(r *http.Request) (*http.Response, error) {
		p := sample()
		p.Path = "/api/newer"
		if err := q.Reconcile([]ShieldCandidate{{ID: "one", Proposal: p}}); err != nil {
			t.Error(err)
		}
		if err := q.Choose("one", ShieldChoice{Excluded: true}); err != nil {
			t.Error(err)
		}
		if err := q.SetOptIn(false); err != nil {
			t.Error(err)
		}
		return nil, r.Context().Err()
	})
	if _, err := q.SendOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	e := q.shield.state.Entries[0]
	if e.Fingerprint == before.Fingerprint || !e.Excluded || e.Attempts != 0 || q.shield.state.DayAttempts != 0 {
		t.Fatalf("cancel reverted concurrent edit: %+v", e)
	}
}
func TestTransportFailureStillCounts(t *testing.T) {
	q := reviewQueue(t)
	entry := q.shield.state.Entries[0]
	q.now = func() time.Time { return time.Unix(entry.Next, 0).UTC() }
	q.client.Transport = clientTransport(func(*http.Request) (*http.Response, error) { return nil, fmt.Errorf("synthetic network failure") })
	if _, err := q.SendOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.shield.state.Entries[0].Attempts != 1 || q.shield.state.DayAttempts != 1 {
		t.Fatal("network failure refunded as local cancellation")
	}
}
func TestSentPrecedesExcluded(t *testing.T) {
	q := reviewQueue(t)
	e := q.shield.state.Entries[0]
	e.State = "sent"
	q.finishShield(e)
	p := sample()
	p.Path = "/api/changed"
	if err := q.Reconcile([]ShieldCandidate{{ID: "one", Proposal: p}}); err != nil {
		t.Fatal(err)
	}
	if err := q.Choose("one", ShieldChoice{Excluded: true}); err != nil {
		t.Fatal(err)
	}
	if err := q.Reconcile([]ShieldCandidate{{ID: "one", Proposal: sample()}}); err != nil {
		t.Fatal(err)
	}
	_, entries := q.ShieldStatus()
	if entries[0].DisplayState != "Sent" {
		t.Fatalf("sent fingerprint represented as local: %+v", entries[0])
	}
}
func TestSenderForecastOrdering(t *testing.T) {
	for _, tie := range []bool{false, true} {
		t.Run(fmt.Sprint(tie), func(t *testing.T) {
			q := reviewQueue(t)
			p := sample()
			p.Path = "/api/other"
			if err := q.Reconcile([]ShieldCandidate{{ID: "z", Proposal: sample()}, {ID: "a", Proposal: p}}); err != nil {
				t.Fatal(err)
			}
			next := q.shield.state.Entries[0].Next
			q.now = func() time.Time { return time.Unix(next+30, 0).UTC() }
			q.shield.state.Entries[0].Next = next + 20
			q.shield.state.Entries[1].Next = next
			if tie {
				q.shield.state.Entries[1].Next = next + 20
			}
			projected := cloneEntries(q.shield.state.Entries)
			q.projectShieldSchedule(projected)
			ready, err := q.prepareShield()
			if err != nil || !ready {
				t.Fatal(ready, err)
			}
			if q.state.Entries[0].ExceptionID != "a" || projected[1].Next >= projected[0].Next {
				t.Fatalf("different order sender=%s forecast=%v", q.state.Entries[0].ExceptionID, projected)
			}
		})
	}
}
func TestForecastIgnoresKnownReceipt(t *testing.T) {
	q := reviewQueue(t)
	p := sample()
	p.Path = "/api/next"
	if err := q.Reconcile([]ShieldCandidate{{ID: "one", Proposal: sample()}, {ID: "two", Proposal: p}}); err != nil {
		t.Fatal(err)
	}
	entry := q.shield.state.Entries[0]
	q.shield.state.Receipts[entry.Fingerprint] = q.now().Unix()
	q.shield.state.DayAttempts = 29
	q.now = func() time.Time { return time.Unix(entry.Next, 0).UTC() }
	q.shield.state.UTCDay = q.now().Format("2006-01-02")
	projected := cloneEntries(q.shield.state.Entries)
	q.projectShieldSchedule(projected)
	if projected[1].Schedule != "tonight (02:00–04:00)" {
		t.Fatal("known receipt consumed forecast budget", projected[1].Schedule)
	}
}
func TestReserveMatchesFingerprint(t *testing.T) {
	q := reviewQueue(t)
	old := q.shield.state.Entries[0]
	old.Attempts = 8
	old.Next += 3600
	p := sample()
	p.Path = "/api/new"
	if err := q.Reconcile([]ShieldCandidate{{ID: "one", Proposal: p}}); err != nil {
		t.Fatal(err)
	}
	if err := q.reserveShield(old); err != nil {
		t.Fatal(err)
	}
	if q.shield.state.Entries[0].Attempts != 0 {
		t.Fatal("edited pattern inherited old reservation")
	}
}
func TestReceiptsSurviveRecreateAndLiveEviction(t *testing.T) {
	q := reviewQueue(t)
	clock := q.now()
	q.now = func() time.Time { clock = clock.Add(time.Second); return clock }
	first := q.shield.state.Entries[0]
	first.State = "sent"
	q.finishShield(first)
	for i := 0; i < 2100; i++ {
		p := sample()
		p.Path = fmt.Sprintf("/api/item-%d", i)
		_, fp, err := Preview(p)
		if err != nil {
			t.Fatal(err)
		}
		q.finishShield(QueueEntry{Fingerprint: fp, State: "sent"})
	}
	if q.shield.state.Receipts[first.Fingerprint] == 0 {
		t.Fatal("live fingerprint evicted")
	}
	// A recently detached fingerprint survives more than the old 128 receipts.
	p := sample()
	p.Path = "/api/detached"
	_, fp, _ := Preview(p)
	q.finishShield(QueueEntry{Fingerprint: fp, State: "sent"})
	for i := 0; i < 200; i++ {
		p := sample()
		p.Path = fmt.Sprintf("/api/later-%d", i)
		_, id, _ := Preview(p)
		q.finishShield(QueueEntry{Fingerprint: id, State: "sent"})
	}
	if err := q.Reconcile([]ShieldCandidate{{ID: "recreated", Proposal: p}}); err != nil {
		t.Fatal(err)
	}
	if q.shield.state.Entries[0].State != "sent" {
		t.Fatal("detached receipt lost before ledger-sized bound")
	}
	path := q.store.path
	endpoint := q.endpoint
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := OpenQueue(path, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if err := again.StartShield(); err != nil {
		t.Fatal(err)
	}
	if again.shield.state.Receipts[fp] == 0 {
		t.Fatal("receipt missing after restart")
	}
}
func TestCapacityDiagnostic(t *testing.T) {
	q := reviewQueue(t)
	err := q.Reconcile(make([]ShieldCandidate, 1001))
	c := &Client{}
	c.recordDeliveryError(err)
	if c.status.Error != "More than 1000 exceptions: automatic sharing is paused." {
		t.Fatal(c.status.Error)
	}
}
func TestReceiptDuringClose(t *testing.T) {
	q := reviewQueue(t)
	entry := q.shield.state.Entries[0]
	q.now = func() time.Time { return time.Unix(entry.Next, 0).UTC() }
	path := q.shield.store.path
	q.client.Transport = clientTransport(func(*http.Request) (*http.Response, error) {
		if err := q.Close(); err != nil {
			t.Error(err)
		}
		if s, err := openStore(path); err == nil {
			s.close()
			t.Error("ledger lock released before in-flight result")
		}
		return &http.Response{StatusCode: 202, Header: http.Header{}, Body: jsonBody(map[string]string{"schema": "waf-profile-receipt/v1", "fingerprint": entry.Fingerprint})}, nil
	})
	if ok, err := q.SendOne(context.Background()); !ok || err != nil {
		t.Fatal(ok, err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var st shieldState
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	if st.Receipts[entry.Fingerprint] == 0 {
		t.Fatal("accepted response lost on close")
	}
	s, err := openStore(path)
	if err != nil {
		t.Fatal("close did not release completed sender", err)
	}
	s.close()
}
func TestReconcileDeepSnapshot(t *testing.T) {
	b, err := os.ReadFile("shield.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "previous := cloneShieldState(q.shield.state)") {
		t.Fatal("Reconcile rollback still aliases Entries and Receipts")
	}
	q := reviewQueue(t)
	snapshot := cloneShieldState(q.shield.state)
	q.shield.state.Entries[0].Proposal.Rules[0] = 123
	q.shield.state.Receipts["new"] = 1
	if snapshot.Entries[0].Proposal.Rules[0] == 123 || snapshot.Receipts["new"] != 0 {
		t.Fatal("deep snapshot aliases mutable state")
	}
}
