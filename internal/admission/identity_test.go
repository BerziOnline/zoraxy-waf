package admission

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestDualIdentityDominance(t *testing.T) {
	for _, topology := range []string{"cdn", "proxy-no-append"} {
		t.Run(topology, func(t *testing.T) {
			for _, flood := range []bool{false, true} {
				t.Run(fmt.Sprint(flood), func(t *testing.T) {
					a := New(Limits{Total: 1, Heavy: 1})
					hold, o := a.Acquire(context.Background(), Heavy, Identity{Effective: "hold"}, 0, Metadata{})
					if o != Started {
						t.Fatal(o)
					}
					ctx, cancel := context.WithCancel(context.Background())
					done := make(chan Outcome, HeavyWaiting+1)
					for i := 0; i < HeavyWaiting; i++ {
						id := Identity{Effective: fmt.Sprint("client", i), Claimed: "proxy"}
						if topology == "cdn" {
							id = Identity{Effective: "cdn", Claimed: fmt.Sprint("client", i)}
						}
						if flood {
							id = Identity{Effective: "flood", Claimed: "claimed-flood"}
							if topology == "cdn" {
								id.Effective = "cdn"
							} else {
								id.Claimed = "proxy"
							}
						}
						go func(id Identity) { l, o := a.Acquire(ctx, Heavy, id, 1, Metadata{}); l.Release(); done <- o }(id)
						waitCount(t, a, i+1)
					}
					incoming := Identity{Effective: "victim", Claimed: "proxy"}
					if topology == "cdn" {
						incoming = Identity{Effective: "cdn", Claimed: "victim"}
					}
					result := make(chan Outcome, 1)
					go func() { l, o := a.Acquire(ctx, Heavy, incoming, 1, Metadata{}); l.Release(); result <- o }()
					if flood {
						select {
						case o := <-done:
							if o != ClientShare {
								t.Fatal(o)
							}
						case <-time.After(time.Second):
							t.Fatal("flooder was not selected")
						}
						waitCount(t, a, HeavyWaiting)
					} else {
						if o := <-result; o != Overload {
							t.Fatal("shared identity penalised a user", o)
						}
					}
					cancel()
					hold.Release()
					n := HeavyWaiting
					if flood {
						n--
						if o := <-result; o == ClientShare {
							t.Fatal("victim penalised", o)
						}
					}
					for i := 0; i < n; i++ {
						<-done
					}
					zero(t, a)
				})
			}
		})
	}
}
func TestLeaseAllowPathAllocations(t *testing.T) {
	a := New(Limits{Total: 2, Heavy: 1})
	meta := NewMetadata(time.Now(), "host", "GET", "/normal")
	if n := testing.AllocsPerRun(100, func() {
		l, o := a.Acquire(context.Background(), Light, Identity{Effective: "192.0.2.1"}, 0, meta)
		if o != Started {
			panic(o)
		}
		l.Release()
	}); n != 0 {
		t.Fatalf("fast admission allocations=%v", n)
	}
}
func TestRouteNeedsFiveRecentSamples(t *testing.T) {
	a := New(Limits{Total: 2, Heavy: 1})
	for i := 0; i < 8; i++ {
		a.Observe(Heavy, "normal", "POST", "/normal", time.Millisecond)
	}
	for i := 0; i < 4; i++ {
		a.Observe(Heavy, "slow", "POST", "/slow", 5*time.Second)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	l, o := a.Acquire(ctx, Heavy, Identity{Effective: "a"}, 0, NewMetadata(time.Now(), "slow", "POST", "/slow"))
	l.Release()
	if o != Started {
		t.Fatal("route with fewer than five samples displaced lane p25", o)
	}
}
