package service

import (
	"context"
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/admission"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

func TestQoSFourWaitingFloodFailuresBecome429AndNotify(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.MaxConcurrent = 1; c.BodyTimeoutMS = 250; c.FailClosed = false })
	hold, o := s.qos.Acquire(context.Background(), admission.Heavy, admission.Identity{Effective: "203.0.113.10"}, 0, admission.Metadata{})
	if o != admission.Started {
		t.Fatal(o)
	}
	defer hold.Release()
	for i := 0; i < 4; i++ {
		code, h := callSniff(t, s, payload("POST", "/flood", "a="+strings.Repeat("x", 8192)))
		if code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "429" {
			t.Fatalf("W6 excess %d: %d %v", i, code, h)
		}
	}
	if n := s.notifier.LimitReportStats().Recorded; n != 4 {
		t.Fatalf("capacity notifications went silent: %d", n)
	}
	if q := s.QoS().Heavy; q.ClientShare != 4 || q.NeverStarted != 4 || q.Inspected != 0 {
		t.Fatal(q)
	}
	hold.Release()
	if st := s.qos.State(); st.Running != 0 || st.Waiting != 0 || st.Bytes != 0 || st.Clients != 0 {
		t.Fatal(st)
	}
}
func TestQoSKnownOversizeAtCapacityCarriesLane(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.MaxConcurrent = 1; c.MaxBodyKB = 1 })
	defer occupyQoS(t, s, true)()
	callSniff(t, s, payload("POST", "/bulk", "a="+strings.Repeat("x", 8192)))
	evs := s.Events().List(events.Filter{})
	// callSniff captures the configured 1-KiB prefix: the actual admission
	// lane is light even though the original body is oversized.
	if len(evs) != 1 || evs[0].Lane != "light" || evs[0].Status != 413 {
		t.Fatal(evs)
	}
}
