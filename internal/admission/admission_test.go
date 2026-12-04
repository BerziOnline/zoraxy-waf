package admission

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

func request(t *testing.T, a *Controller, lane Lane, client string, bytes int) func() {
	t.Helper()
	r, o := a.Admit(context.Background(), lane, client, bytes)
	if o != Started {
		t.Fatalf("admit: %s", o)
	}
	return r
}
func waitCount(t *testing.T, a *Controller, n int) {
	t.Helper()
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) {
		if a.State().Waiting == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("waiting != %d: %+v", n, a.State())
}
func zero(t *testing.T, a *Controller) {
	t.Helper()
	if s := a.State(); s.Running != 0 || s.Waiting != 0 || s.Bytes != 0 || s.Clients != 0 {
		t.Fatalf("leak: %+v", s)
	}
}
func TestLimitsAndRelease(t *testing.T) {
	a := New(Limits{Total: 2, Heavy: 1})
	h := request(t, a, Heavy, "a", 1)
	l := request(t, a, Light, "b", 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan Outcome, 1)
	go func() { r, o := a.Admit(ctx, Heavy, "c", 100); r(); done <- o }()
	waitCount(t, a, 1)
	l()
	if s := a.State(); s.HeavyRunning != 1 || s.Waiting != 1 {
		t.Fatal(s)
	}
	cancel()
	if o := <-done; o != Canceled {
		t.Fatal(o)
	}
	h()
	h()
	zero(t, a)
}
func TestFairFIFO(t *testing.T) {
	a := New(Limits{Total: 1, Heavy: 1})
	release := request(t, a, Light, "hold", 0)
	out := make(chan string, 4)
	next := make(chan func(), 4)
	for i, client := range []string{"a", "a", "b", "b"} {
		id := fmt.Sprintf("%s%d", client, i)
		go func(c, id string) {
			r, o := a.Admit(context.Background(), Light, c, 10)
			if o != Started {
				out <- string(o)
				return
			}
			next <- r
			out <- id
		}(client, id)
		waitCount(t, a, i+1)
	}
	release()
	for _, want := range []string{"a0", "b2", "a1", "b3"} {
		if got := <-out; got != want {
			t.Fatalf("got %s want %s", got, want)
		}
		(<-next)()
	}
	zero(t, a)
}
func TestByteBudgetAndCancel(t *testing.T) {
	a := New(Limits{Total: 1, Heavy: 1})
	release := request(t, a, Light, "hold", 0)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan Outcome, 1)
	go func() { r, o := a.Admit(ctx, Light, "a", WaitingBytes); r(); done <- o }()
	waitCount(t, a, 1)
	r, o := a.Admit(context.Background(), Heavy, "b", 1)
	r()
	if o != Overload {
		t.Fatal(o)
	}
	cancel()
	<-done
	release()
	zero(t, a)
}
func TestDominatingClientLosesNewest(t *testing.T) {
	a := New(Limits{Total: 1, Heavy: 1})
	release := request(t, a, Heavy, "hold", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Outcome, HeavyWaiting+1)
	for i := 0; i < HeavyWaiting; i++ {
		go func() { r, o := a.Admit(ctx, Heavy, "flood", 1); r(); done <- o }()
		waitCount(t, a, i+1)
	}
	other := make(chan Outcome, 1)
	go func() { r, o := a.Admit(ctx, Heavy, "other", 1); r(); other <- o }()
	if o := <-done; o != ClientShare {
		t.Fatal(o)
	}
	waitCount(t, a, HeavyWaiting)
	release()
	if o := <-other; o != Started {
		t.Fatal(o)
	}
	cancel()
	for i := 1; i < HeavyWaiting; i++ {
		<-done
	}
	zero(t, a)
}
func TestEmptyClientNotDominantAndIPv6(t *testing.T) {
	if ClientKey("") != "" {
		t.Fatal("empty client grouped")
	}
	if ClientKey("2001:db8:1:2::1") != ClientKey("2001:db8:1:2::ffff") {
		t.Fatal("IPv6 not /64")
	}
	if ClientKey("2001:db8:1:3::1") == ClientKey("2001:db8:1:2::1") {
		t.Fatal("different /64 grouped")
	}
	a := New(Limits{Total: 1, Heavy: 1})
	release := request(t, a, Heavy, "hold", 0)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < HeavyWaiting; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); r, _ := a.Admit(ctx, Heavy, "", 1); r() }()
		waitCount(t, a, i+1)
	}
	r, o := a.Admit(context.Background(), Heavy, "", 1)
	r()
	if o != Overload {
		t.Fatal(o)
	}
	cancel()
	wg.Wait()
	release()
	zero(t, a)
}
func TestDeadlineAndLastStart(t *testing.T) {
	a := New(Limits{Total: 1, Heavy: 1})
	for i := 0; i < 5; i++ {
		a.Observe(Heavy, "h", "GET", "/", 2*time.Second)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	r, o := a.Admit(ctx, Heavy, "a", 0)
	r()
	if o != Deadline {
		t.Fatal(o)
	}
	zero(t, a)
	ctx = WithTiming(context.Background(), time.Now().Add(-3*time.Second), "example", "GET", "/x/123")
	r, o = a.Admit(ctx, Light, "a", 0)
	r()
	if o != CorePassed {
		t.Fatal(o)
	}
	zero(t, a)
}
func TestResizeUnderLoad(t *testing.T) {
	a := New(Limits{Total: 2, Heavy: 2})
	r1 := request(t, a, Heavy, "a", 1)
	r2 := request(t, a, Heavy, "b", 1)
	a.Resize(Limits{Total: 1, Heavy: 1})
	done := make(chan struct{})
	go func() {
		r, o := a.Admit(context.Background(), Light, "c", 1)
		if o != Started {
			t.Error(o)
		}
		r()
		close(done)
	}()
	waitCount(t, a, 1)
	r1()
	if s := a.State(); s.Running != 1 || s.Waiting != 1 {
		t.Fatal(s)
	}
	r2()
	<-done
	zero(t, a)
}
func TestRouteCacheBoundAndShape(t *testing.T) {
	a := New(Limits{Total: 2, Heavy: 1})
	for i := 0; i < 1200; i++ {
		a.Observe(Heavy, "host", "POST", fmt.Sprintf("/route-%d/item/123", i), time.Millisecond)
	}
	if n := a.RouteCount(); n != 1000 {
		t.Fatal(n)
	}
	if Shape("/a/123/550e8400-e29b-41d4-a716-446655440000?q=secret") != "/a/*/*" {
		t.Fatal("shape")
	}
}
