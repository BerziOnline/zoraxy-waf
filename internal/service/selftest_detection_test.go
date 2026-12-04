package service

import (
	"context"
	"testing"
	"zoraxy-waf-plugin/internal/config"
)

func TestSelfTestDetection(t *testing.T) {
	if raceBuild {
		t.Skip("real deadline checked in non-race gate")
	}
	for _, mode := range []string{config.ModeLearn, config.ModeReport} {
		t.Run(mode, func(t *testing.T) {
			s := newSvc(t, Options{MaintenanceEvery: -1})
			setMode(t, s, mode)
			result, err := s.SelfTest(context.Background(), "mm.home.example")
			if err != nil {
				t.Fatal(err)
			}
			c := result.Checks[1]
			if !c.Pass || c.Action != "allow" || c.Reason != "waf-942100" {
				t.Fatalf("detected SQL should pass without blocking: %+v", c)
			}
		})
	}
}

// Regression: on a host addressed by its IP (CRS 920350 adds score), the
// synthetic probe without Content-Length also hit 920180 and crossed the
// threshold, so the harmless probe was reported as blocked.
func TestSelfTestBenignPassesOnIPHost(t *testing.T) {
	if raceBuild {
		t.Skip("real deadline checked in non-race gate")
	}
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock)
	result, err := s.SelfTest(context.Background(), "172.16.90.69")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range result.Checks {
		if c.Reason == "waf-920180" || !c.Pass {
			t.Fatalf("%s: %+v", c.Name, c)
		}
	}
}
