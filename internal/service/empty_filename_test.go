package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/admission"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

func TestEmptyFilenameIsText(t *testing.T) {
	for _, filename := range []string{`""`, ``} {
		t.Run(filename, func(t *testing.T) {
			p := payload("POST", "/upload", "--b\r\nContent-Disposition: form-data; name=\"x\"; filename="+filename+"\r\n\r\n"+strings.Repeat("x", 8192)+"\r\n--b--\r\n")
			p.Header["Content-Type"] = []string{"multipart/form-data; boundary=b"}
			if got := classifyQoS(p, 64, 4096); got != admission.Heavy {
				t.Fatal("empty filename bypassed text budget", got)
			}
		})
	}
}
func TestSeparateHeaderBudget(t *testing.T) {
	for _, tc := range []struct {
		name        string
		count, size int
		want        admission.Lane
	}{{"browser", 8, 200, admission.Light}, {"bytes", 1, 17000, admission.Heavy}, {"lines", 65, 1, admission.Heavy}} {
		t.Run(tc.name, func(t *testing.T) {
			p := payload("GET", "/", "")
			for i := 0; i < tc.count; i++ {
				p.Header[fmt.Sprintf("X-Test-%d", i)] = []string{strings.Repeat("x", tc.size)}
			}
			if got := classifyQoS(p, 64, 4096); got != tc.want {
				t.Fatal(got, tc.want)
			}
		})
	}
}

type r2ObserveEngine struct {
	fakeEngine
	tick    func()
	abort   func()
	failure error
}

func (e *r2ObserveEngine) Inspect(context.Context, *engine.Request, engine.Options) (engine.Decision, error) {
	e.tick()
	if e.abort != nil {
		e.abort()
	}
	return engine.Decision{}, e.failure
}
func TestOnlyCompletedInspectionsTrain(t *testing.T) {
	for _, kind := range []string{"error", "canceled", "core-passed", "complete"} {
		t.Run(kind, func(t *testing.T) {
			clock := newClock()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			e := &r2ObserveEngine{tick: func() { clock.Add(time.Millisecond) }}
			if kind == "error" {
				e.failure = errors.New("aborted")
			}
			if kind == "canceled" {
				e.abort = cancel
			}
			if kind == "core-passed" {
				e.tick = func() { clock.Add(3 * time.Second) }
			}
			s := newSvc(t, Options{MaintenanceEvery: -1, InspectionNow: clock.Now, Build: func(config.Config) (engine.Engine, error) { return e, nil }})
			setMode(t, s, config.ModeBlock)
			snap := s.acquire()
			defer s.release(snap)
			s.evaluate(ctx, snap, snap.cfg.Effective("shop.example", ""), payload("GET", "/", ""))
			want := 0
			if kind == "complete" {
				want = 1
			}
			if n := s.qos.RouteCount(); n != want {
				t.Fatalf("%s trained %d route(s), want %d", kind, n, want)
			}
			if n := s.QoS().Light.Checked; int(n) != want {
				t.Fatalf("%s claimed checked=%d want=%d", kind, n, want)
			}
		})
	}
}
