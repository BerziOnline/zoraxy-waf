package community

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type clientTransport func(*http.Request) (*http.Response, error)

func (f clientTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestClientOptOutCancelsWorkerAndCloseJoins(t *testing.T) {
	started := make(chan struct{}, 1)
	stopped := make(chan struct{}, 1)
	rt := clientTransport(func(r *http.Request) (*http.Response, error) {
		started <- struct{}{}
		<-r.Context().Done()
		stopped <- struct{}{}
		return nil, r.Context().Err()
	})
	c := OpenClient(t.TempDir(), &OperatorSettings{BrokerURL: "https://broker.example/v1/proposals"}, rt)
	defer c.Close()
	q := Proposal{Schema: ProposalSchema, Service: "mattermost", ProfileVersion: 3, Kind: "exception", Rules: []int{942151}, TargetClass: "sqli", Argument: "json.message", Method: "POST", Path: "/api/v4/posts"}
	// Drive the real sender at its persisted, jittered night time.
	if err := c.ReconcileShield([]ShieldCandidate{{ID: "one", Proposal: q}}); err != nil {
		t.Fatal(err)
	}
	c.q.mu.Lock()
	clock := time.Unix(c.q.shield.state.NightStart, 0).In(time.Local)
	c.q.now = func() time.Time { return clock }
	c.q.mu.Unlock()
	c.BindShield(func(ctx context.Context, send bool) error {
		if send {
			return c.SendShield(ctx)
		}
		return nil
	})
	if err := c.Consent(true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Enqueue(q); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(6 * time.Second):
		t.Fatal("sender did not start")
	}
	if err := c.Consent(false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("opt-out did not cancel")
	}
	c.Close()
	if st := c.Status(); st.Enabled || len(st.Entries) != 1 {
		t.Fatal(st)
	}
	// Lifetime store lock is released only after the worker joined.
	next, err := OpenQueue(filepath.Join(c.q.store.path, "..", "queue.json"), "https://broker.example/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	next.Close()
}

type countingBody struct{ n *atomic.Int64 }

func (b countingBody) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	b.n.Add(int64(len(p)))
	return len(p), nil
}
func (countingBody) Close() error { return nil }
func TestClientDownloadStreamingBoundAndDeadline(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	n := atomic.Int64{}
	settings := &OperatorSettings{CatalogueURL: "https://catalogue.example/current", MinimumListVersion: 1, Keys: map[string]string{"test-key": base64.StdEncoding.EncodeToString(pub)}}
	c := OpenClient(t.TempDir(), settings, clientTransport(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("ambient credentials")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, ContentLength: -1, Body: countingBody{&n}}, nil
	}))
	defer c.Close()
	if err := c.Refresh(context.Background()); err == nil {
		t.Fatal("oversize accepted")
	}
	if n.Load() != MaxCatalogueBytes+1 {
		t.Fatal("unbounded read", n.Load())
	}
	c.http.Transport = clientTransport(func(r *http.Request) (*http.Response, error) { <-r.Context().Done(); return nil, r.Context().Err() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := c.Refresh(ctx); err == nil {
		t.Fatal("deadline accepted")
	}
	if c.Status().CatalogueReady {
		t.Fatal("failed verification available")
	}
}
func TestClientUnconfiguredHasNoNetworkOrConsent(t *testing.T) {
	c := OpenClient(t.TempDir(), nil, clientTransport(func(*http.Request) (*http.Response, error) {
		t.Error("unexpected network")
		return &http.Response{StatusCode: 500, Body: io.NopCloser(strings.NewReader(""))}, nil
	}))
	defer c.Close()
	if c.Consent(true) == nil || c.Refresh(context.Background()) == nil || c.Status().Enabled {
		t.Fatal("unconfigured enabled")
	}
}
