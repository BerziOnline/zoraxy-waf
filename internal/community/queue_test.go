package community

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func queueTest(t *testing.T, h http.HandlerFunc) (*Queue, *httptest.Server, string) {
	t.Helper()
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	path := filepath.Join(t.TempDir(), "queue.json")
	q, err := OpenQueue(path, s.URL+"/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	q.client.Transport = s.Client().Transport
	t.Cleanup(func() { q.Close() })
	return q, s, path
}
func receipt(w http.ResponseWriter, id string) {
	w.WriteHeader(202)
	fmt.Fprintf(w, `{"schema":"waf-profile-receipt/v1","fingerprint":%q}`, id)
}
func TestQueueOptInPersistDeduplicatePreview(t *testing.T) {
	var calls atomic.Int32
	q, s, path := queueTest(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		p, err := ParseProposal(b)
		if err != nil {
			t.Error(err)
		}
		want, id, _ := Preview(p)
		if string(want) != string(b) {
			t.Error("privacy preview mismatch")
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("credentials sent")
		}
		receipt(w, id)
	})
	if q.Enabled() {
		t.Fatal("default enabled")
	}
	if _, err := q.Enqueue(sample()); err != ErrDisabled {
		t.Fatal(err)
	}
	if _, err := q.SendOne(context.Background()); err != ErrDisabled || calls.Load() != 0 {
		t.Fatal("off sent")
	}
	if err := q.SetOptIn(true); err != nil {
		t.Fatal(err)
	}
	id, err := q.Enqueue(sample())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = q.Enqueue(sample())
	if len(q.Entries()) != 1 {
		t.Fatal("dedup")
	}
	entries := q.Entries()
	entries[0].Proposal.Rules[0] = 949110
	if _, err := OpenQueue(path, s.URL+"/v1/proposals"); err == nil {
		t.Fatal("multiple file owners")
	}
	q.Close()
	q2, err := OpenQueue(path, s.URL+"/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	defer q2.Close()
	q2.client.Transport = s.Client().Transport
	if ok, err := q2.SendOne(context.Background()); !ok || err != nil {
		t.Fatalf("send %v %v", ok, err)
	}
	if calls.Load() != 1 || q2.Entries()[0].State != "sent" || q2.Entries()[0].Fingerprint != id {
		t.Fatal("receipt")
	}
	_, _ = q2.Enqueue(sample())
	_, _ = q2.SendOne(context.Background())
	if calls.Load() != 1 {
		t.Fatal("sent duplicate")
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("file permissions")
	}
	if err := q2.SetOptIn(false); err != nil {
		t.Fatal(err)
	}
	q2.Close()
	q3, err := OpenQueue(path, s.URL+"/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	defer q3.Close()
	if q3.Enabled() {
		t.Fatal("optout not persistent")
	}
}
func TestQueueRetryAfterRestartAndBoundedAttempts(t *testing.T) {
	var calls atomic.Int32
	q, s, path := queueTest(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "7200")
		w.WriteHeader(429)
	})
	clock := time.Unix(1800000000, 0)
	q.now = func() time.Time { return clock }
	_ = q.SetOptIn(true)
	_, _ = q.Enqueue(sample())
	if ok, err := q.SendOne(context.Background()); ok || err != nil {
		t.Fatal(ok, err)
	}
	q.Close()
	q2, err := OpenQueue(path, s.URL+"/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	defer q2.Close()
	q2.client.Transport = s.Client().Transport
	q2.now = func() time.Time { return clock }
	p := sample()
	p.ProfileVersion++
	_, _ = q2.Enqueue(p)
	_, _ = q2.SendOne(context.Background())
	if calls.Load() != 1 {
		t.Fatal("retry-after not global/persistent")
	}
	for range 8 {
		clock = clock.Add(7201 * time.Second)
		_, _ = q2.SendOne(context.Background())
	}
	if q2.Entries()[0].Attempts != 8 || q2.Entries()[0].State != "failed" {
		t.Fatalf("retry budget: %+v", q2.Entries()[0])
	}
}
func TestQueueBoundsCorruptionAndNoRedirect(t *testing.T) {
	var targetCalls atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { targetCalls.Add(1) }))
	defer target.Close()
	q, _, path := queueTest(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target.URL)
		w.WriteHeader(307)
	})
	_ = q.SetOptIn(true)
	for i := range MaxQueueEntries {
		p := sample()
		p.ProfileVersion = i
		if _, err := q.Enqueue(p); err != nil {
			t.Fatal(err)
		}
	}
	p := sample()
	p.ProfileVersion = MaxQueueEntries
	if _, err := q.Enqueue(p); err != ErrFull {
		t.Fatal(err)
	}
	_, _ = q.SendOne(context.Background())
	if targetCalls.Load() != 0 {
		t.Fatal("redirect followed")
	}
	q.Close()
	if err := os.WriteFile(path, []byte(`{"enabled":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenQueue(path, "https://broker.invalid/v1/proposals"); err == nil {
		t.Fatal("corrupt file resets state")
	}
	for _, endpoint := range []string{"http://broker.invalid/v1/proposals", "https://u:p@broker.invalid/v1/proposals", "https://broker.invalid/v1/proposals?q=1"} {
		if _, err := OpenQueue(filepath.Join(t.TempDir(), "q"), endpoint); err == nil {
			t.Fatal(endpoint)
		}
	}
}
func TestQueueDisableCancelsNonblockingIO(t *testing.T) {
	entered := make(chan struct{})
	exited := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	q, _, _ := queueTest(t, func(w http.ResponseWriter, r *http.Request) { close(entered); <-release })
	_ = q.SetOptIn(true)
	_, _ = q.Enqueue(sample())
	go func() { defer close(exited); _, _ = q.SendOne(context.Background()) }()
	<-entered
	if _, err := q.SendOne(context.Background()); err != ErrBusy {
		t.Fatal(err)
	}
	if err := q.SetOptIn(false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("I/O not cancelled")
	}
	if len(q.Entries()) != 1 {
		t.Fatal("pause deleted pending work")
	}
}
func TestQueueConcurrentDedup(t *testing.T) {
	q, _, _ := queueTest(t, func(w http.ResponseWriter, r *http.Request) {})
	_ = q.SetOptIn(true)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if _, err := q.Enqueue(sample()); err != nil {
				t.Error(err)
			}
			_ = q.Entries()
		})
	}
	wg.Wait()
	if len(q.Entries()) != 1 {
		t.Fatal("parallel dedup")
	}
}
func TestQueueBadReceiptAndPermanentFailure(t *testing.T) {
	for _, status := range []int{202, 400, 500} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			q, _, _ := queueTest(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"schema":"waf-profile-receipt/v1","fingerprint":"wrong"}`))
			})
			_ = q.SetOptIn(true)
			_, _ = q.Enqueue(sample())
			if ok, err := q.SendOne(context.Background()); ok || err != nil {
				t.Fatal(ok, err)
			}
			if status == 400 && q.Entries()[0].State != "failed" {
				t.Fatal("permanent error retried")
			}
		})
	}
	now := time.Now().UTC().Truncate(time.Second)
	if retrySeconds(now.Add(time.Hour).Format(http.TimeFormat), now) != 3600 || retrySeconds("999999999", now) != 31536000 || retrySeconds("bad", now) != 0 {
		t.Fatal("retry parse")
	}
}
