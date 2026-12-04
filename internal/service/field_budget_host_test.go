package service

import (
	"fmt"
	"testing"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

func TestBudgetCanonicalHostAndCache(t *testing.T) {
	s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
	for i := 0; i < 1000; i++ {
		s.Events().Add(events.Event{ID: fmt.Sprint(i), Host: "app.example", Method: "POST", Path: fmt.Sprintf("/p/%d", i), BodyFields: 1411, ContentClass: "structured", InspectionLimit: "fields"})
	}
	s.Events().Close()
	if rows := s.FieldBudgetViews("APP.EXAMPLE:443"); len(rows) != 1000 {
		t.Errorf("canonical host: %d", len(rows))
	}
	s.FieldBudget("app.example", "POST", "/p/1")
	result := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			s.FieldBudget("app.example", "POST", "/p/1")
		}
	})
	if n := result.AllocedBytesPerOp(); n > 65536 {
		t.Errorf("warm tuple lookup copied retained events: %d B/op", n)
	}
}
