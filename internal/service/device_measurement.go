package service

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"zoraxy-waf-plugin/internal/admission"
	"zoraxy-waf-plugin/internal/engine"
)

type MeasurementRow struct {
	SizeKB   int     `json:"size_kb"`
	MedianMS float64 `json:"median_ms"`
	MinMS    float64 `json:"min_ms"`
	MaxMS    float64 `json:"max_ms"`
}
type DeviceMeasurement struct {
	State         string           `json:"state"`
	SizeKB        int              `json:"size_kb"`
	Run           int              `json:"run"`
	Rows          []MeasurementRow `json:"rows"`
	RecommendedKB int              `json:"recommended_kb"`
	Message       string           `json:"message,omitempty"`
}
type deviceMeter struct {
	sync.Mutex
	last     time.Time
	cancel   context.CancelCauseFunc
	revision uint64
	done     chan struct{}
	view     DeviceMeasurement
}

func (s *Service) Measurement() DeviceMeasurement {
	m := &s.meter
	m.Lock()
	defer m.Unlock()
	v := m.view
	v.Rows = slices.Clone(v.Rows)
	if v.State == "" {
		v.State = "idle"
	}
	return v
}
func (s *Service) CancelMeasurement() {
	m := &s.meter
	m.Lock()
	defer m.Unlock()
	if m.cancel != nil {
		m.cancel(context.Canceled)
	}
}

var errMeasurementChanged = errors.New("Settings changed during the measurement. Start it again.")

// Wait only for this worker to release its retired engine, not for unrelated requests.
func (s *Service) stopOldMeasurement(revision uint64, limit time.Duration) {
	m := &s.meter
	m.Lock()
	if m.cancel == nil || m.revision != revision {
		m.Unlock()
		return
	}
	done := m.done
	m.cancel(errMeasurementChanged)
	m.Unlock()
	select {
	case <-done:
	case <-time.After(limit):
	}
}
func (s *Service) StartMeasurement() (int, error) {
	return s.startMeasurement(2 * time.Minute)
}
func (s *Service) startMeasurement(timeout time.Duration) (int, error) {
	m := &s.meter
	m.Lock()
	defer m.Unlock()
	if m.cancel != nil {
		return 409, errors.New("A measurement is already running.")
	}
	now := s.Now()
	if !m.last.IsZero() && now.Sub(m.last) < time.Minute {
		return 429, errors.New("Wait one minute between measurements.")
	}
	snap := s.acquire()
	if snap == nil {
		return 503, ErrSelfTestStopped
	}
	if snap.cfg.Engine != "coraza" {
		s.release(snap)
		return 400, errors.New("Measurement is available with Coraza only.")
	}
	revision := snap.cfg.Revision
	s.inflight.Add(1) // Close waits for the worker, without retaining its starting engine.
	s.release(snap)
	deadline, stop := context.WithTimeout(s.alertCtx, timeout)
	ctx, cancel := context.WithCancelCause(deadline)
	done := make(chan struct{})
	m.revision, m.done = revision, done
	m.cancel = cancel
	m.last = now
	m.view = DeviceMeasurement{State: "running", SizeKB: 128, Run: 1}
	go func() {
		defer s.inflight.Done()
		defer stop()
		defer cancel(nil)
		defer close(done)
		err := s.measureSizes(ctx, revision)
		m.Lock()
		defer m.Unlock()
		m.cancel = nil
		switch {
		case errors.Is(context.Cause(ctx), errMeasurementChanged):
			m.view.State = "failed"
			m.view.Message = errMeasurementChanged.Error()
			m.view.RecommendedKB = 0
		case errors.Is(ctx.Err(), context.Canceled):
			m.view.State = "cancelled"
			m.view.RecommendedKB = 0
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			m.view.State = "failed"
			m.view.Message = "Measurement stopped after 2 minutes."
			m.view.RecommendedKB = 0
		case err != nil:
			m.view.State = "failed"
			m.view.Message = err.Error()
		default:
			m.view.State = "done"
		}
	}()
	return 202, nil
}
func (s *Service) measureSizes(ctx context.Context, revision uint64) error {
	for _, kb := range []int{128, 64, 32, 16} {
		// One benign value of precisely the selected body size. No request goes to an upstream.
		body := []byte(`{"v":"` + strings.Repeat("a", kb*1024-8) + `"}`)
		req := &engine.Request{ID: "device-measurement", Method: "POST", RawURI: "/measure", Host: "measure.invalid", Proto: "HTTP/1.1", ClientIP: "127.0.0.1", Header: map[string][]string{"Content-Type": {"application/json"}, "Content-Length": {strconv.Itoa(len(body))}, "User-Agent": {"device-measurement"}}, Body: body}

		var times [5]float64
		for i := range times {
			m := &s.meter
			m.Lock()
			m.view.Run = i + 1
			m.view.SizeKB = kb
			m.Unlock()
			if err := ctx.Err(); err != nil {
				return err
			}
			release, out := s.admit(ctx, admission.Heavy, "", len(body))
			if out != admission.Started {
				release()
				return errors.New("No inspection place was available.")
			}
			err := func() error {
				defer release()
				snap := s.acquire()
				if snap == nil {
					return ErrSelfTestStopped
				}
				defer s.release(snap)
				if snap.cfg.Revision != revision {
					return errMeasurementChanged
				}
				e := snap.cfg.Effective("", "")
				opts := engine.Options{ParanoiaLevel: e.ParanoiaLevel, MaxFields: e.MaxFields, URLMaxFields: e.URLMaxFields, URLFieldOverflow: e.URLFieldOverflow, FieldOverflow: e.FieldOverflow}
				sample, stop := context.WithTimeout(ctx, time.Duration(e.BodyTimeoutMS)*time.Millisecond)
				defer stop()
				start := time.Now()
				d, err := snap.engine.Inspect(sample, req, opts)
				times[i] = float64(time.Since(start)) / float64(time.Millisecond)
				s.mu.Lock()
				changed := s.current.cfg.Revision != revision
				s.mu.Unlock()
				if changed {
					return errMeasurementChanged
				}
				if err != nil || sample.Err() != nil || d.Interrupted || d.InspectionLimit != "" {
					return errors.New("The engine did not finish checking the sample.")
				}
				return nil
			}()
			if err != nil {
				return err
			}
		}
		sort.Float64s(times[:])
		row := MeasurementRow{SizeKB: kb, MedianMS: times[2], MinMS: times[0], MaxMS: times[4]}
		m := &s.meter
		m.Lock()
		m.view.Rows = append(m.view.Rows, row)
		ok := row.MaxMS < 800
		if ok {
			m.view.RecommendedKB = kb
		}
		m.Unlock()
		if ok {
			return nil
		}
	}
	return nil
}
