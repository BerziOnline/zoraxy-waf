package service

import (
	"fmt"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

func TestMissingBodyIsNotAnOversizeRejection(t *testing.T) {
	for _, mode := range []string{config.ModeBlock, config.ModeReport, config.ModeLearn} {
		for _, failClosed := range []bool{false, true} {
			for _, reject := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/closed=%t/reject=%t", mode, failClosed, reject), func(t *testing.T) {
					s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
					setMode(t, s, mode, func(c *config.Config) { c.FailClosed = failClosed; c.RejectOversize = reject })
					p := payload("POST", "/api", "")
					p.Header["Content-Type"] = []string{"application/json"}
					p.Header["Content-Length"] = []string{"20"}
					code, h := postSniff(t, s, p)
					blocked := failClosed && mode == config.ModeBlock
					if blocked {
						if s.Stats().Oversize != 1 {
							t.Fatalf("missing-body rejection missing from live counters: %+v", s.Stats())
						}
						if code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "503" {
							t.Fatalf("missing body uses fail-closed, got %d %v", code, h)
						}
					} else {
						if code != wire.SniffSkip {
							t.Fatalf("missing body is not proof of oversize, got %d %v", code, h)
						}
						items := s.Events().List(events.Filter{})
						if len(items) != 1 || items[0].Coverage != "partial" || items[0].Partial != events.PartialBody {
							t.Fatalf("missing body coverage lost: %+v", items)
						}
					}
					// A later complete delivery may clear the current health warning,
					// but must never erase historical incomplete-inspection counters.
					p.Body, p.BodyIncluded = []byte(`{"a":1}`), true
					p.Header["Content-Length"] = []string{"7"}
					if code, _ := postSniff(t, s, p); code != wire.SniffSkip {
						t.Fatalf("complete benign body: %d", code)
					}
					if s.Health().BodiesMissing != 0 {
						t.Fatal("body delivery did not clear current health note")
					}
					if !blocked {
						now := s.Now()
						c := s.History().Window(now.Add(-time.Hour), now.Add(time.Hour))
						if c.Partial != 1 || c.NotFullyInspected() != 1 {
							t.Fatalf("historical gap lost after recovery: %+v", c)
						}
					}
				})
			}
		}
	}
}

func TestMissingBodyStillRejectsAHeaderAttack(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) {
		return &fakeEngine{decision: engine.Decision{Interrupted: true, Status: 403}}, nil
	}})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.FailClosed = false; c.RejectOversize = true })
	p := payload("POST", "/api", "")
	p.Header["Content-Length"] = []string{"20"}
	if code, h := postSniff(t, s, p); code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "403" {
		t.Fatalf("header detection must still win: %d %v", code, h)
	}
}
