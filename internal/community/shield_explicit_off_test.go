package community

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExplicitOffSurvivesLedgerFailure(t *testing.T) {
	q := reviewQueue(t)
	spool, ledger := q.store.path, q.shield.store.path
	q.shield.store.path = filepath.Dir(ledger)
	if err := q.SetOptIn(false); err == nil {
		t.Fatal("expected storage failure")
	}
	raw, err := os.ReadFile(spool)
	if err != nil {
		t.Fatal(err)
	}
	var state queueState
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if state.Enabled {
		t.Error("explicit OFF never reached writable spool")
	}
	q.shield.store.path = ledger
	q.Close()
	reopened, err := OpenQueue(spool, q.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err := reopened.StartShield(); err != nil {
		t.Fatal(err)
	}
	if reopened.Enabled() {
		t.Error("explicit OFF lost after restart")
	}
}
func TestLocalCancelDoesNotImposeRetryAfter(t *testing.T) {
	for _, code := range []int{429, 503} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			q := reviewQueue(t)
			entry := q.shield.state.Entries[0]
			q.now = func() time.Time { return time.Unix(entry.Next, 0).UTC() }
			q.client.Transport = clientTransport(func(r *http.Request) (*http.Response, error) {
				if err := q.SetOptIn(false); err != nil {
					t.Error(err)
				}
				return &http.Response{StatusCode: code, Header: http.Header{"Retry-After": []string{"7200"}}, Body: jsonBody(map[string]string{})}, nil
			})
			if ok, err := q.SendOne(context.Background()); ok || err != nil {
				t.Fatal(ok, err)
			}
			if q.state.PauseUntil != 0 || q.shield.state.PauseUntil != 0 {
				t.Errorf("local cancel imposed global pause: spool=%d ledger=%d", q.state.PauseUntil, q.shield.state.PauseUntil)
			}
			raw, err := os.ReadFile(q.store.path)
			if err != nil {
				t.Fatal(err)
			}
			var disk queueState
			if err := json.Unmarshal(raw, &disk); err != nil {
				t.Fatal(err)
			}
			if disk.PauseUntil != 0 {
				t.Error("cancel pause persisted on disk")
			}
			if q.shield.state.Entries[0].Attempts != 0 || q.shield.state.DayAttempts != 0 {
				t.Error("cancel consumed reservation")
			}
		})
	}
}
