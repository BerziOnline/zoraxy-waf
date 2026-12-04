package admission

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestClaimedCannotBuyQueuePlaces(t *testing.T) {
	a := New(Limits{Total: 1, Heavy: 1})
	hold := request(t, a, Heavy, "hold", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer hold()
	done := make(chan struct{}, 4)
	for i := 0; i < 4; i++ {
		id := Identity{Effective: "192.0.2.1", Claimed: fmt.Sprintf("198.51.100.%d", i+1)}
		go func() { l, _ := a.Acquire(ctx, Heavy, id, 0, Metadata{}); l.Release(); done <- struct{}{} }()
		waitCount(t, a, i+1)
	}
	a.mu.Lock()
	groups := len(a.lanes[Heavy].clients)
	a.mu.Unlock()
	cancel()
	hold()
	for i := 0; i < 4; i++ {
		<-done
	}
	if groups != 1 {
		t.Fatalf("claimed addresses bought %d queue places", groups)
	}
	zero(t, a)
}
func TestRoutesAreSeparateByLane(t *testing.T) {
	a := New(Limits{Total: 2, Heavy: 1})
	for i := 0; i < 5; i++ {
		a.Observe(Heavy, "h", "POST", "/same", 2*time.Second)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	l, o := a.Acquire(ctx, Light, Identity{}, 0, NewMetadata(time.Now(), "h", "POST", "/same"))
	l.Release()
	if o != Started {
		t.Fatal("heavy samples rejected light route", o)
	}
}
func TestRunningMayFinishNow(t *testing.T) {
	a := New(Limits{Total: 1, Heavy: 1})
	hold := request(t, a, Heavy, "hold", 0)
	defer hold()
	for i := 0; i < 5; i++ {
		a.Observe(Heavy, "h", "POST", "/x", 500*time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	done := make(chan Outcome, 1)
	go func() {
		l, o := a.Acquire(ctx, Heavy, Identity{Effective: "other"}, 0, NewMetadata(time.Now(), "h", "POST", "/x"))
		l.Release()
		done <- o
	}()
	until := time.Now().Add(2 * time.Second)
	for a.State().Waiting == 0 {
		select {
		case o := <-done:
			t.Fatalf("first waiter pessimistically rejected: %s", o)
		default:
		}
		if time.Now().After(until) {
			t.Fatal("waiter did not enqueue")
		}
		time.Sleep(time.Millisecond)
	}
	hold()
	if o := <-done; o != Started {
		t.Fatal(o)
	}
	zero(t, a)
}

// There is currently no reachable behavioural distinction: a dominating newest
// incoming entry is itself an eviction candidate. This structural regression
// guards the mandated fallback consistency rather than inventing a reproduction.
func TestFullQueueFallbackUsesPolicy(t *testing.T) {
	b, e := os.ReadFile("admission.go")
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(b), "a.remove(l, e, Overload)") {
		t.Fatal("queue-full fallback bypasses q.failure")
	}
}
func TestEmptyIdentityFairness(t *testing.T) {
	for _, first := range []string{"", "named"} {
		t.Run(first, func(t *testing.T) {
			a := New(Limits{Total: 1, Heavy: 1})
			hold := request(t, a, Heavy, "hold", 0)
			defer hold()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{}, 5)
			started := make(chan string, 5)
			advance := make(chan struct{})
			other := ""
			if first == "" {
				other = "named"
			}
			for i := 0; i < 5; i++ {
				id := first
				if i == 4 {
					id = other
				}
				go func(id string) {
					l, o := a.Acquire(ctx, Heavy, Identity{Effective: id}, 0, Metadata{})
					if o == Started {
						started <- id
						select {
						case <-advance:
						case <-ctx.Done():
						}
					}
					l.Release()
					done <- struct{}{}
				}(id)
				waitCount(t, a, i+1)
			}
			hold()
			one := <-started
			advance <- struct{}{}
			two := <-started
			cancel()
			for i := 0; i < 5; i++ {
				<-done
			}
			if one != first || two != other {
				t.Fatalf("unfair first=%q second=%q, want %q then %q", one, two, first, other)
			}
			zero(t, a)
		})
	}
}
