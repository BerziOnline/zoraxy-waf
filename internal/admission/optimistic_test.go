package admission

import (
	"context"
	"testing"
	"time"
)

func TestOptimisticOutlierDoesNotPreventNormalInspection(t *testing.T) {
	a := New(Limits{Total: 2, Heavy: 1})
	for i := 0; i < 10; i++ {
		a.Observe(Heavy, "h", "POST", "/bulk", time.Millisecond)
	}
	a.Observe(Heavy, "h", "POST", "/bulk", 20*time.Second)
	ctx, cancel := context.WithTimeout(WithTiming(context.Background(), time.Now(), "h", "POST", "/bulk"), 100*time.Millisecond)
	defer cancel()
	r, o := a.Admit(ctx, Heavy, "a", 0)
	r()
	if o != Started {
		t.Fatal("slow outlier excluded a normal request", o)
	}
	zero(t, a)
}
func TestFourFloodWaitExpiriesArePolicyDecisions(t *testing.T) {
	a := New(Limits{Total: 1, Heavy: 1})
	for j := 0; j < 80; j++ {
		a.Observe(Heavy, "h", "POST", "/bulk", time.Millisecond)
	}
	hold := request(t, a, Heavy, "flood", 0)
	defer hold()
	// Reproduces the four non-429 paths of benchmark workload W6: admitted waiting calls
	// expire while the same client's running inspection still occupies the lane.
	for i := 0; i < 4; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		r, o := a.Admit(ctx, Heavy, "flood", 1)
		r()
		cancel()
		if o != ClientShare {
			t.Fatalf("expiry %d fell through failure policy: %s", i, o)
		}
	}
	hold()
	zero(t, a)
}
