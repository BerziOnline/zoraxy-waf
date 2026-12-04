package community

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIntegrationFinalizeFailurePersistsDisabledAndRestartStaysOff(t *testing.T) {
	for _, broken := range []string{"ledger", "spool"} {
		t.Run(broken, func(t *testing.T) {
			q := reviewQueue(t)
			entry := q.shield.state.Entries[0]
			q.now = func() time.Time { return time.Unix(entry.Next, 0).UTC() }
			spoolPath, ledgerPath := q.store.path, q.shield.store.path
			q.client.Transport = clientTransport(func(*http.Request) (*http.Response, error) {
				q.mu.Lock()
				if broken == "ledger" {
					q.shield.store.path = filepath.Dir(ledgerPath)
				} else {
					q.store.path = filepath.Dir(spoolPath)
				}
				q.mu.Unlock()
				return &http.Response{StatusCode: 202, Header: http.Header{}, Body: jsonBody(map[string]string{"schema": "waf-profile-receipt/v1", "fingerprint": entry.Fingerprint})}, nil
			})
			ok, err := q.SendOne(context.Background())
			if !ok || err == nil {
				t.Fatal("expected successful receipt and failed final write", ok, err)
			}
			surviving := spoolPath
			if broken == "spool" {
				surviving = ledgerPath
			}
			raw, e := os.ReadFile(surviving)
			if e != nil {
				t.Fatal(e)
			}
			var flags struct {
				Enabled bool `json:"enabled"`
			}
			if json.Unmarshal(raw, &flags) != nil {
				t.Fatal("invalid persisted state")
			}
			if flags.Enabled {
				t.Error("writable store remains ON after paired write failed")
			}
			q.store.path, q.shield.store.path = spoolPath, ledgerPath
			q.Close()
			again, e := OpenQueue(spoolPath, q.endpoint)
			if e != nil {
				t.Fatal(e)
			}
			defer again.Close()
			if e := again.StartShield(); e != nil {
				t.Fatal(e)
			}
			if again.Enabled() {
				t.Error("restart re-enabled after partial persistence failure")
			}
			for _, path := range []string{spoolPath, ledgerPath} {
				raw, e := os.ReadFile(path)
				if e != nil {
					t.Fatal(e)
				}
				if json.Unmarshal(raw, &flags) != nil || flags.Enabled {
					t.Errorf("both recovered stores must be OFF: %s", path)
				}
			}
			if again.shield.state.Receipts[entry.Fingerprint] == 0 {
				t.Error("accepted receipt lost")
			}
		})
	}
}
func TestIntegrationTransientLedgerFailureWritesBothOff(t *testing.T) {
	q := reviewQueue(t)
	calls := 0
	err := q.persistBoth(q.persist, func() error {
		calls++
		if calls == 1 {
			q.failClosed()
			return ErrStore
		}
		return q.persistShield()
	})
	if err == nil || calls != 2 {
		t.Fatal("failure must remain visible and OFF retry must run", err, calls)
	}
	for _, path := range []string{q.store.path, q.shield.store.path} {
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		var flags struct {
			Enabled bool `json:"enabled"`
		}
		if json.Unmarshal(raw, &flags) != nil || flags.Enabled {
			t.Fatal("disk flag remained ON", path)
		}
	}
}
func TestIntegrationSendRefusesUnavailableOrDisabled(t *testing.T) {
	hits := 0
	transport := clientTransport(func(*http.Request) (*http.Response, error) {
		hits++
		t.Error("unexpected network request")
		return nil, context.Canceled
	})
	for _, settings := range []*OperatorSettings{nil, {BrokerURL: "http://invalid.example/v1/proposals"}} {
		c := OpenClient(t.TempDir(), settings, transport)
		if c.Status().Configured {
			t.Fatal("fixture unexpectedly configured")
		}
		if err := c.SendShield(context.Background()); err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	q := reviewQueue(t)
	q.client.Transport = transport
	if err := q.SetOptIn(false); err != nil {
		t.Fatal(err)
	}
	c := &Client{q: q}
	if err := c.SendShield(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := q.SendOne(context.Background()); err != ErrDisabled {
		t.Fatal("queue missing disabled guard", err)
	}
	if hits != 0 {
		t.Fatal(hits)
	}
}
