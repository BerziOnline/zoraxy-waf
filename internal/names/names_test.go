package names

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type fakeResolver struct {
	mu    sync.Mutex
	ptr   map[string][]string
	hosts map[string][]string
	calls []string
	hold  chan struct{}
}

func (f *fakeResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "ptr "+addr)
	v, ok := f.ptr[addr]
	hold := f.hold
	f.mu.Unlock()
	if hold != nil {
		<-hold
	}
	if !ok {
		return nil, errors.New("no name")
	}
	return v, nil
}

func (f *fakeResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "host "+host)
	v, ok := f.hosts[host]
	if !ok {
		return nil, errors.New("no address")
	}
	return v, nil
}

func (f *fakeResolver) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }

func TestNameOnlyForTheOwnNetwork(t *testing.T) {
	f := &fakeResolver{ptr: map[string][]string{"10.0.0.41": {"desk.example.org."}, "203.0.113.9": {"evil.example."}}}
	c := New(f)
	if got := c.Name("10.0.0.41"); got != "" {
		t.Fatalf("first read waits for nobody, got %q", got)
	}
	c.Wait()
	if got := c.Name("10.0.0.41"); got != "desk.example.org" {
		t.Fatalf("name: %q", got)
	}
	if got := c.Name("203.0.113.9"); got != "" {
		t.Fatalf("public address named: %q", got)
	}
	c.Wait()
	if got := c.Name("203.0.113.9"); got != "" || f.count() != 1 {
		t.Fatalf("public address looked up: %q, calls %v", got, f.calls)
	}
	for _, ip := range []string{"192.168.1.5", "172.16.0.1", "127.0.0.1", "fd00::1", "100.64.1.2", "::ffff:10.1.2.3"} {
		if !Local(ip) {
			t.Errorf("%s is local", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "100.128.0.1", "2001:db8::1", "", "x"} {
		if Local(ip) {
			t.Errorf("%s is not local", ip)
		}
	}
}

func TestNameCachedAndRetried(t *testing.T) {
	f := &fakeResolver{ptr: map[string][]string{}}
	now := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	c := New(f)
	c.now = func() time.Time { return now }
	c.Name("10.0.0.5")
	c.Wait()
	c.Name("10.0.0.5")
	c.Wait()
	if f.count() != 1 {
		t.Fatalf("a missing name is cached: %v", f.calls)
	}
	f.mu.Lock()
	f.ptr["10.0.0.5"] = []string{"nas.home.arpa."}
	f.mu.Unlock()
	now = now.Add(missing + time.Second)
	c.Name("10.0.0.5")
	c.Wait()
	if got := c.Name("10.0.0.5"); got != "nas.home.arpa" {
		t.Fatalf("retried after %v: %q", missing, got)
	}
	now = now.Add(found - time.Second)
	c.Name("10.0.0.5")
	c.Wait()
	if f.count() != 2 {
		t.Fatalf("a found name is kept for %v: %v", found, f.calls)
	}
}

func TestNameDropsOddAnswers(t *testing.T) {
	f := &fakeResolver{ptr: map[string][]string{"10.0.0.6": {"bad name`@all.", "ok-host.home.arpa."}}}
	c := New(f)
	c.Name("10.0.0.6")
	c.Wait()
	if got := c.Name("10.0.0.6"); got != "ok-host.home.arpa" {
		t.Fatalf("got %q", got)
	}
}

func TestLookupsAreBounded(t *testing.T) {
	f := &fakeResolver{ptr: map[string][]string{}, hold: make(chan struct{})}
	c := New(f)
	for i := 0; i < 20; i++ {
		c.Name(fmt.Sprintf("10.0.1.%d", i+1))
	}
	time.Sleep(50 * time.Millisecond)
	if n := f.count(); n != parallel {
		t.Fatalf("lookups at once: %d, want %d", n, parallel)
	}
	close(f.hold)
	c.Wait()
}

func TestAddrs(t *testing.T) {
	f := &fakeResolver{hosts: map[string][]string{"app.home.arpa": {"10.0.0.52", "10.0.0.52", "::ffff:10.0.0.53"}}}
	c := New(f)
	if got := c.Addrs("10.0.0.77"); len(got) != 1 || got[0] != "10.0.0.77" {
		t.Fatalf("literal: %v", got)
	}
	if got := c.Addrs("[fd00::5]"); len(got) != 1 || got[0] != "fd00::5" {
		t.Fatalf("v6 literal: %v", got)
	}
	c.Addrs("App.home.arpa.")
	c.Wait()
	got := c.Addrs("app.home.arpa")
	if len(got) != 2 || got[0] != "10.0.0.52" || got[1] != "10.0.0.53" {
		t.Fatalf("addrs: %v", got)
	}
	if c.Addrs("not a name") != nil {
		t.Fatal("invalid name looked up")
	}
	var none *Cache
	if none.Name("10.0.0.1") != "" || none.Addrs("x") != nil {
		t.Fatal("nil cache")
	}
}

// A full cache drops expired entries first and keeps the rest, then makes room
// without starting over.
func TestFullCacheMakesRoom(t *testing.T) {
	c := New(&fakeResolver{ptr: map[string][]string{"10.0.0.1": {"new.home.arpa"}}})
	now := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	for i := 0; i < maxCached; i++ {
		until := now.Add(time.Hour)
		if i%2 == 0 {
			until = now.Add(-time.Second) // expired
		}
		c.names[fmt.Sprintf("k%d", i)] = entry{until: until}
	}
	c.names["10.0.0.23"] = entry{value: []string{"kept.home.arpa"}, until: now.Add(time.Hour)}
	c.Name("10.0.0.1")
	c.Wait()
	if n := len(c.names); n != maxCached/2+2 {
		t.Fatalf("after expired entries went: %d entries", n)
	}
	if c.Name("10.0.0.1") != "new.home.arpa" || c.Name("10.0.0.23") != "kept.home.arpa" {
		t.Fatal("new and fresh entries stay")
	}
	for i := 0; i < maxCached; i++ {
		c.names[fmt.Sprintf("f%d", i)] = entry{until: now.Add(time.Hour)}
	}
	c.names["10.0.0.2"] = entry{} // expired: looked up again
	c.Name("10.0.0.2")
	c.Wait()
	if n := len(c.names); n >= maxCached*3/4+1 || n < maxCached/2 {
		t.Fatalf("full of fresh entries: %d entries", n)
	}
}

// A report waits for the names of its own-network addresses, but not forever.
func TestResolveWaitsForNames(t *testing.T) {
	f := &fakeResolver{ptr: map[string][]string{"10.0.0.41": {"desk.example.org."}}}
	c := New(f)
	c.Resolve(context.Background(), []string{"10.0.0.41", "10.0.0.42", "203.0.113.9", "x"})
	if got := c.Name("10.0.0.41"); got != "desk.example.org" {
		t.Fatalf("name: %q", got)
	}
	slow := New(&fakeResolver{hold: make(chan struct{})})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() { slow.Resolve(ctx, []string{"10.0.0.41"}); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Resolve ignores its deadline")
	}
	(*Cache)(nil).Resolve(context.Background(), []string{"10.0.0.41"})
}
