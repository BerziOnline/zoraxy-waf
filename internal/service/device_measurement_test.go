package service

import (
	"context"
	"errors"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

func TestDeviceMeasurementSharesQueueAndCanBeCancelled(t *testing.T) {
	f := &fakeEngine{}
	s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return f, nil }})
	release := occupyQoS(t, s, false)
	defer release()
	if _, err := s.StartMeasurement(); err != nil {
		t.Fatal(err)
	}
	if code, _ := s.StartMeasurement(); code != 409 {
		t.Fatalf("second start: %d", code)
	}
	until := time.Now().Add(time.Second)
	for s.qos.State().Waiting == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if s.qos.State().Waiting != 1 || f.calls.Load() != 0 {
		t.Fatal("measurement bypassed inspection queue")
	}
	s.CancelMeasurement()
	waitMeasurement(t, s, "cancelled")
	if code, _ := s.StartMeasurement(); code != 429 {
		t.Fatalf("cooldown: %d", code)
	}
}
func waitMeasurement(t *testing.T, s *Service, state string) DeviceMeasurement {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		v := s.Measurement()
		if v.State == state {
			return v
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("wanted %s, got %+v", state, s.Measurement())
	return DeviceMeasurement{}
}
func TestDeviceMeasurementStopsAfterFiveFastChecks(t *testing.T) {
	f := &fakeEngine{}
	s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return f, nil }})
	if _, err := s.StartMeasurement(); err != nil {
		t.Fatal(err)
	}
	v := waitMeasurement(t, s, "done")
	if v.RecommendedKB != 128 || len(v.Rows) != 1 || f.calls.Load() != 5 {
		t.Fatalf("unexpected result: %+v", v)
	}
	r := v.Rows[0]
	if r.SizeKB != 128 || r.MinMS > r.MedianMS || r.MedianMS > r.MaxMS {
		t.Fatal(r)
	}
}

type waitingSample struct {
	fakeEngine
	entered chan time.Duration
}

func (f *waitingSample) Inspect(ctx context.Context, _ *engine.Request, _ engine.Options) (engine.Decision, error) {
	d, _ := ctx.Deadline()
	f.entered <- time.Until(d)
	<-ctx.Done()
	return engine.Decision{}, ctx.Err()
}
func TestSavingDuringSampleStopsOnlyTheMeasurement(t *testing.T) {
	f := &waitingSample{entered: make(chan time.Duration, 1)}
	s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return f, nil }})
	if _, err := s.StartMeasurement(); err != nil {
		t.Fatal(err)
	}
	defer s.CancelMeasurement()
	select {
	case remaining := <-f.entered:
		if remaining > time.Duration(s.Current().BodyTimeoutMS)*time.Millisecond {
			t.Error("sample has only the worker deadline")
		}
	case <-time.After(time.Second):
		t.Fatal("sample never entered")
	}
	for i := 0; i < 2; i++ {
		if _, err := s.Apply(func(c *config.Config) error { c.BodyTimeoutMS++; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	v := waitMeasurement(t, s, "failed")
	if v.Message != "Settings changed during the measurement. Start it again." {
		t.Fatal(v)
	}
}
func TestQueuedMeasurementDoesNotPinSettings(t *testing.T) {
	s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
	release := occupyQoS(t, s, false)
	defer func() {
		if release != nil {
			release()
		}
	}()
	if _, err := s.StartMeasurement(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := s.Apply(func(c *config.Config) error { c.BodyTimeoutMS++; return nil }); err != nil {
			t.Fatalf("save %d: %v", i+1, err)
		}
	}
	release()
	release = nil
	v := waitMeasurement(t, s, "failed")
	if v.Message != "Settings changed during the measurement. Start it again." {
		t.Fatal(v)
	}
}
func TestMeasurementExplainsDeadlineAndEngineFailure(t *testing.T) {
	for _, tc := range []struct{ name, want string }{{"deadline", "Measurement stopped after 2 minutes."}, {"engine", "The engine did not finish checking the sample."}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{err: errors.New("failure")}, nil }})
			timeout := time.Minute
			if tc.name == "deadline" {
				timeout = 0
			}
			if _, err := s.startMeasurement(timeout); err != nil {
				t.Fatal(err)
			}
			v := waitMeasurement(t, s, "failed")
			if v.Message != tc.want || v.RecommendedKB != 0 {
				t.Fatal(v)
			}
		})
	}
}

type sizeSensitiveEngine struct {
	fakeEngine
	fastKB int
	last   int
}

func (f *sizeSensitiveEngine) Inspect(ctx context.Context, r *engine.Request, o engine.Options) (engine.Decision, error) {
	kb := len(r.Body) / 1024
	if kb != f.last && kb > f.fastKB {
		time.Sleep(805 * time.Millisecond)
	}
	f.last = kb
	return f.fakeEngine.Inspect(ctx, r, o)
}
func TestMeasurementFindsLargestAffordableSize(t *testing.T) {
	for _, fast := range []int{32, 0} {
		f := &sizeSensitiveEngine{fastKB: fast}
		s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return f, nil }})
		if _, err := s.StartMeasurement(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for s.Measurement().State == "running" && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		v := s.Measurement()
		sizes := []int{128, 64, 32}
		if fast == 0 {
			sizes = append(sizes, 16)
		}
		if v.State != "done" || v.RecommendedKB != fast || len(v.Rows) != len(sizes) || int(f.calls.Load()) != 5*len(sizes) {
			t.Fatal(v)
		}
		for i, k := range sizes {
			if v.Rows[i].SizeKB != k {
				t.Fatal(v)
			}
		}
	}
}
