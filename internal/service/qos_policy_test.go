package service

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/admission"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

type slowQoSReader struct {
	b    *bytes.Reader
	once bool
	tick func()
}

func (r *slowQoSReader) Read(p []byte) (int, error) {
	if !r.once {
		r.once = true
		r.tick()
	}
	return r.b.Read(p)
}
func TestQoSDeadlineIncludesDecode(t *testing.T) {
	e := &fakeEngine{}
	clock := newClock()
	s := newSvc(t, Options{MaintenanceEvery: -1, InspectionNow: clock.Now, Build: func(config.Config) (engine.Engine, error) { return e, nil }})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.BodyTimeoutMS = 250 })
	raw, _ := json.Marshal(payload("GET", "/", ""))
	r := httptest.NewRequest("POST", "http://127.0.0.1/inspect", &slowQoSReader{b: bytes.NewReader(raw), tick: func() { clock.Add(300 * time.Millisecond) }})
	w := httptest.NewRecorder()
	s.IPCHandler().ServeHTTP(w, r)
	if w.Code != 503 || e.calls.Load() != 0 || s.QoS().Light.NeverStarted != 1 || s.QoS().Light.Inspected != 0 {
		t.Fatal(w.Code, e.calls.Load(), s.QoS())
	}
}
func TestQoSClientSharePolicyAndCoalescing(t *testing.T) {
	for _, mode := range []string{config.ModeBlock, config.ModeLearn, config.ModeReport} {
		t.Run(mode, func(t *testing.T) {
			// Repeats coalesce per wall-clock minute: a fixed service clock keeps the
			// three rejections in one minute however slow the machine is.
			s := newSvc(t, Options{MaintenanceEvery: -1, Now: newClock().Now, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
			setMode(t, s, mode, func(c *config.Config) { c.MaxConcurrent = 1; c.BodyTimeoutMS = 2500; c.FailClosed = false })
			running, o := s.admit(context.Background(), admission.Heavy, "flood", 0)
			if o != admission.Started {
				t.Fatal(o)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); r, _ := s.admit(ctx, admission.Heavy, "203.0.113.10", 0); r() }()
			until := time.Now().Add(time.Second)
			for s.qos.State().Waiting < 1 && time.Now().Before(until) {
				time.Sleep(time.Millisecond)
			}
			// One waiting request leaves only a small finish budget for the newest
			// request of the same client. It is a policy denial, not fail-open.
			snap := s.acquire()
			e := snap.cfg.Effective("shop.example", "")
			e.BodyTimeoutMS = 1000
			for i := 0; i < 3; i++ {
				r, err := s.evaluate(context.Background(), snap, e, payload("POST", "/flood", "a="+strings.Repeat("x", 8192)))
				if err != nil {
					t.Fatal(err)
				}
				if mode == config.ModeBlock && (r.Action != "deny" || r.Status != 429) {
					t.Fatal(r)
				}
				if mode != config.ModeBlock && r.Action != "allow" {
					t.Fatal(r)
				}
			}
			s.release(snap)
			cancel()
			<-done
			running()
			if q := s.QoS().Heavy; q.ClientShare != 3 || q.NeverStarted != 3 {
				t.Fatal(q)
			}
			s.flushQoS(true)
			evs := s.Events().List(events.Filter{})
			var count uint64
			for _, ev := range evs {
				count += ev.CoalescedCount
				if ev.Lane != "heavy" || ev.InspectionLimit != "client_share" {
					t.Fatal(ev)
				}
			}
			if count != 3 || len(evs) != 2 {
				t.Fatal(count, len(evs))
			}
			if st := s.qos.State(); st.Running != 0 || st.Waiting != 0 || st.Bytes != 0 || st.Clients != 0 {
				t.Fatal(st)
			}
		})
	}
}
