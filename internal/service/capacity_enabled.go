//go:build capacitybench

package service

import (
	"context"
	"fmt"
	"runtime"
	"time"
	"zoraxy-waf-plugin/internal/admission"
)

type CapacityTiming struct {
	Entered    bool    `json:"entered"`
	Started    bool    `json:"started"`
	WaitMS     float64 `json:"wait_ms"`
	InspectMS  float64 `json:"inspect_ms"`
	EvaluateMS float64 `json:"evaluate_ms"`
}
type capacityTimingKey struct{}

func WithCapacityTiming(ctx context.Context, t *CapacityTiming) context.Context {
	return context.WithValue(ctx, capacityTimingKey{}, t)
}
func capacityBegin(ctx context.Context) func(string) {
	t, _ := ctx.Value(capacityTimingKey{}).(*CapacityTiming)
	if t == nil {
		return func(string) {}
	}
	t.Entered = true
	begin := time.Now()
	var start time.Time
	return func(stage string) {
		switch stage {
		case "inspect":
			start = time.Now()
			t.Started = true
			t.WaitMS = float64(start.Sub(begin)) / 1e6
		case "inspected":
			t.InspectMS = float64(time.Since(start)) / 1e6
		case "done":
			t.EvaluateMS = float64(time.Since(begin)) / 1e6
			if !t.Started {
				t.WaitMS = t.EvaluateMS
			}
		}
	}
}

// Benchmark-only variant; QoS-b deliberately exceeds the production CPU cap
// to test the rejected scheduling alternative. Never compiled into releases.
func (s *Service) CapacityVariant(variant string) error {
	cores := runtime.GOMAXPROCS(0)
	switch variant {
	case "QoS-a":
	case "QoS-b":
		s.qos.Resize(admission.Limits{Total: 16, Heavy: max(1, cores-1)})
	case "QoS-c":
		s.qos.Resize(admission.Limits{Total: 2 * cores, Heavy: 2})
	default:
		return fmt.Errorf("%s requires the matching baseline binary", variant)
	}
	return nil
}
