package service

import (
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/wire"
)

func TestLimitPolicyKnownOversizeCannotFailOpenAtCapacity(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.MaxConcurrent = 1; c.MaxBodyKB = 1; c.FailClosed = false })
	snap := s.acquire()
	defer s.release(snap)
	defer occupyQoS(t, s, true)()
	p := payload("POST", "/bulk", "x="+strings.Repeat("a", 2048))
	code, h := callSniff(t, s, p)
	if code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "413" {
		t.Fatalf("known oversize was forwarded at capacity: %d %v", code, h)
	}
}
