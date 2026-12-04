package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

func TestSelfTestBusyIsolated(t *testing.T) {
	for _, full := range []bool{true, false} {
		t.Run(map[bool]string{true: "full_slots", false: "inspection_deadline"}[full], func(t *testing.T) {
			s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &opsEngine{}, nil }})
			setMode(t, s, config.ModeBlock)
			snap := s.acquire()
			defer s.release(snap)
			if full {
				defer occupyQoS(t, s, false)()
			}
			state := func() string {
				b, _ := json.Marshal([]any{s.Stats(), s.ev.List(events.Filter{}), s.learn.Snapshot(), s.hist.Summary(time.UTC), s.notifier.Stats(), s.notifier.LimitReportStats(), s.limits.Snapshot()})
				return string(b)
			}
			before := state()
			ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
			defer cancel()
			res, err := s.SelfTest(ctx, "shop.example")
			if err != nil {
				t.Fatal(err)
			}
			if after := state(); after != before {
				t.Fatalf("selftest changed state: %s -> %s", before, after)
			}
			for _, c := range res.Checks {
				if c.Pass || !strings.Contains(c.Error, "WAF busy") {
					t.Errorf("busy check: %+v", c)
				}
			}
		})
	}
}
func TestDeadlineTiming(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &opsEngine{}, nil }})
	snap := s.acquire()
	defer s.release(snap)
	e := snap.cfg.Effective("shop.example", "")
	e.Mode = config.ModeReport
	// Leave sufficient scheduling margin on the shared race-test machine.
	e.BodyTimeoutMS = 250
	s.evaluate(context.Background(), snap, e, payload("GET", "/", ""))
	rows := s.ev.List(events.Filter{})
	if len(rows) != 1 || rows[0].InspectMS <= 0 || rows[0].InspectionLimit != "time" {
		t.Fatalf("deadline timing %+v", rows)
	}
	t.Logf("engine deadline inspect_ms=%f wait_ms=%f", rows[0].InspectMS, rows[0].WaitMS)
}
