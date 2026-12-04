package service

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

type opsEngine struct {
	fakeEngine
	cancel context.CancelFunc
}

func (e *opsEngine) Inspect(ctx context.Context, r *engine.Request, o engine.Options) (engine.Decision, error) {
	if e.cancel != nil {
		e.cancel()
	}
	<-ctx.Done()
	return engine.Decision{}, ctx.Err()
}
func TestOpsSelfTestNoWrites(t *testing.T) {
	if raceBuild {
		t.Skip("bulk self-test uses the product deadline; verified by the mandatory non-race service gate")
	}
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.FieldOverflow = config.FieldOverflowPrefix })
	snapshot := func() string {
		b, _ := json.Marshal([]any{s.Stats(), s.ev.List(events.Filter{}), s.learn.Snapshot(), s.hist.Summary(time.UTC), s.notifier.Stats(), s.notifier.LimitReportStats(), s.limits.Snapshot()})
		return string(b)
	}
	before := snapshot()
	result, err := s.SelfTest(context.Background(), "shop.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range result.Checks {
		if c.Name == "bulk-4800" && (c.Fields != 4800 || c.CheckedFields == nil || *c.CheckedFields != s.Current().MaxFields) {
			t.Fatalf("field counts missing or wrong: %+v", c)
		}
		if !c.Pass {
			t.Fatalf("selftest %+v", result)
		}
	}
	if after := snapshot(); before != after {
		t.Fatalf("self-test wrote state\nbefore=%s\nafter=%s", before, after)
	}
}

func TestOpsCancellation(t *testing.T) {
	for _, stage := range []string{"inspection", "wait", "deadline"} {
		t.Run(stage, func(t *testing.T) {
			e := &opsEngine{}
			s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return e, nil }})
			snap := s.acquire()
			defer s.release(snap)
			effective := snap.cfg.Effective("shop.example", "")
			effective.Mode = config.ModeReport
			// Leave scheduling margin before the test-only blocking deadline.
			effective.BodyTimeoutMS = 250
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if stage == "inspection" {
				e.cancel = cancel
			}
			if stage == "wait" {
				defer occupyQoS(t, s, false)()
				timer := time.AfterFunc(10*time.Millisecond, cancel)
				defer timer.Stop()
			}
			before := s.notifier.LimitReportStats()
			hist := s.hist.Summary(time.UTC)
			_, err := s.evaluate(ctx, snap, effective, payload("GET", "/static/a.js", ""))
			if err == nil {
				t.Fatal("expected stopped check")
			}
			ev := s.ev.List(events.Filter{})
			if stage == "deadline" {
				if len(ev) != 1 || ev[0].InspectionLimit != "time" {
					t.Fatalf("deadline event %+v", ev)
				}
				b, _ := json.Marshal(ev[0])
				if !strings.Contains(string(b), "inspect_ms") || !strings.Contains(string(b), "wait_ms") {
					t.Fatal("missing timing", string(b))
				}
				return
			}
			if len(ev) != 0 {
				t.Fatalf("caller left created %d event(s)", len(ev))
			}
			b, _ := json.Marshal(s.Stats())
			var st map[string]any
			json.Unmarshal(b, &st)
			if st["ClientLeft"] != float64(1) || s.Stats().Errors != 0 || s.Stats().Saturated != 0 {
				t.Fatalf("stats %s", b)
			}
			if before != s.notifier.LimitReportStats() || !reflect.DeepEqual(hist, s.hist.Summary(time.UTC)) {
				t.Fatal("cancellation changed notices/history")
			}
		})
	}
}
