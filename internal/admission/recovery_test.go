package admission

import (
	"context"
	"testing"
	"time"
)

func TestEstimatesRecoverAfterTransientCPULoss(t *testing.T) {
	a := New(Limits{Total: 2, Heavy: 1})
	for i := 0; i < 5; i++ {
		a.Observe(Heavy, "host", "POST", "/bulk", 20*time.Second)
	}
	ctx, cancel := context.WithTimeout(WithTiming(context.Background(), time.Now(), "host", "POST", "/bulk"), 2*time.Second)
	defer cancel()
	r, o := a.Admit(ctx, Heavy, "client", 0)
	r()
	if o != CoreWindow {
		t.Fatal("fresh slow route must predict cutoff, not claim elapsed core time", o)
	}
	a.mu.Lock()
	old := time.Now().Add(-time.Minute)
	for i := range a.lanes[Heavy].costs.v {
		a.lanes[Heavy].costs.v[i].at = old
	}
	k := routeKey("host", "POST", "/bulk")
	k.lane = Heavy
	v := a.routes[k].Value.(*routeCost)
	for i := range v.costs.v {
		v.costs.v[i].at = old
	}
	a.mu.Unlock()
	r, o = a.Admit(ctx, Heavy, "client", 0)
	if o != Started {
		t.Fatal("expired samples prevented recovery", o)
	}
	r()
	zero(t, a)
	a.Observe(Heavy, "host", "POST", "/bulk", 10*time.Millisecond)
	a.mu.Lock()
	cost, n := v.costs.quartile(time.Now())
	a.mu.Unlock()
	if cost != 10*time.Millisecond || n != 1 {
		t.Fatal(cost, n)
	}
}
