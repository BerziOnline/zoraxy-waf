package service

import (
	"context"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/admission"
)

// occupyQoS replaces test manipulation of snapshot semaphores. It exercises
// real admission and always drains the controller to zero at cleanup.
func occupyQoS(t *testing.T, s *Service, full bool) func() {
	t.Helper()
	var releases []func()
	for i := 0; i < s.qos.State().Limits.Total; i++ {
		r, o := s.admit(context.Background(), admission.Light, "fixture", 0)
		if o != admission.Started {
			t.Fatal(o)
		}
		releases = append(releases, r)
	}
	cancel := func() {}
	done := make(chan struct{})
	if full {
		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		go func() {
			defer close(done)
			r, _ := s.admit(ctx, admission.Light, "waiting", admission.WaitingBytes)
			r()
		}()
		until := time.Now().Add(time.Second)
		for s.qos.State().Waiting != 1 && time.Now().Before(until) {
			time.Sleep(time.Millisecond)
		}
		if s.qos.State().Waiting != 1 {
			t.Fatal("fixture did not queue")
		}
	} else {
		close(done)
	}
	return func() {
		cancel()
		<-done
		for _, r := range releases {
			r()
		}
	}
}
func resizeQoSTest(s *Service, slots int) {
	s.qos.Resize(admission.Limits{Total: slots, Heavy: max(1, slots-1)})
}
