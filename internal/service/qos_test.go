package service

import (
	"context"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/admission"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

func TestQoSApplySharesAdmission(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.MaxConcurrent = 1 })
	a := s.qos
	r, o := a.Admit(context.Background(), admission.Light, "a", 1)
	if o != admission.Started {
		t.Fatal(o)
	}
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.MaxBodyKB = 32 })
	if s.qos != a || a.State().Running != 1 {
		t.Fatal("save replaced admission")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	snap := s.acquire()
	defer s.release(snap)
	_, err := s.evaluate(ctx, snap, snap.cfg.Effective("shop.example", ""), payload("GET", "/", ""))
	if err == nil {
		t.Fatal("new snapshot bypassed running budget")
	}
	r()
	if st := a.State(); st.Running != 0 || st.Waiting != 0 || st.Bytes != 0 || st.Clients != 0 {
		t.Fatal(st)
	}
}

type qosLateEngine struct {
	fakeEngine
	cancel context.CancelFunc
	clock  *clock
}

func (e *qosLateEngine) Inspect(ctx context.Context, r *engine.Request, o engine.Options) (engine.Decision, error) {
	e.clock.Add(3 * time.Second)
	e.cancel()
	return engine.Decision{InspectionLimit: "json_memory", Interrupted: true, Status: 403, Matches: []engine.Match{{RuleID: 942100, Message: "attack"}}}, nil
}
func TestQoSCorePassedRetainsMatches(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock := newClock()
	e := &qosLateEngine{cancel: cancel, clock: clock}
	s := newSvc(t, Options{MaintenanceEvery: -1, InspectionNow: clock.Now, Build: func(config.Config) (engine.Engine, error) { return e, nil }})
	setMode(t, s, config.ModeBlock)
	snap := s.acquire()
	defer s.release(snap)
	effective := snap.cfg.Effective("shop.example", "")
	// The fake engine advances only the elapsed-time clock. No production
	// deadline is widened and no wall-clock sleep is needed.
	s.evaluate(ctx, snap, effective, payload("GET", "/", ""))
	if s.Stats().ClientLeft != 0 {
		t.Fatal("core cancellation called client left")
	}
	evs := s.Events().List(events.Filter{})
	if len(evs) != 1 || !evs[0].CorePassed || evs[0].InspectionLimit != "json_memory" || len(evs[0].Matches) != 1 || evs[0].Matches[0].RuleID != 942100 {
		t.Fatalf("core outcome %+v", evs)
	}
}
