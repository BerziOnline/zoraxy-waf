package service

import (
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

func TestBodyRejectionNamesTheActualLimit(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) {
		return &fakeEngine{decision: engine.Decision{FieldLimit: true}}, nil
	}})
	setMode(t, s, config.ModeBlock, func(c *config.Config) {
		c.MaxBodyKB = 1
		c.RejectOversize = true
		c.FieldOverflow = config.FieldOverflowPrefix
	})
	p := payload("POST", "/api", "data="+strings.Repeat("x", 2048))
	if code, h := callSniff(t, s, p); code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "413" {
		t.Fatalf("body must be rejected: %d %v", code, h)
	}
	list := s.Events().List(events.Filter{})
	if len(list) != 1 || list[0].InspectionLimit != "body" || list[0].Partial != events.PartialBody || list[0].LimitAction != "blocked" {
		t.Fatalf("prefix field policy did not cause the denial: %+v", list)
	}
}

func TestEventStatusMatchesNormalizedDenial(t *testing.T) {
	for _, mode := range []string{config.ModeBlock, config.ModeReport} {
		t.Run(mode, func(t *testing.T) {
			s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) {
				return &fakeEngine{decision: engine.Decision{Interrupted: true, Status: 0}}, nil
			}})
			setMode(t, s, mode)
			code, h := callSniff(t, s, payload("GET", "/", ""))
			if mode == config.ModeBlock && (code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "403") {
				t.Fatalf("normalized response: %d %v", code, h)
			}
			list := s.Events().List(events.Filter{})
			if len(list) != 1 || list[0].Status != 403 {
				t.Fatalf("event must show actual/would-be HTTP status: %+v", list)
			}
		})
	}
}
