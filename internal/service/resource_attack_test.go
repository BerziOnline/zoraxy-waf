package service

import (
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

func TestParserResourceFailureStillBlocksURLAttackThroughSniff(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	for _, policy := range []string{config.FieldOverflowPrefix, config.FieldOverflowBlock} {
		t.Run(policy, func(t *testing.T) {
			setMode(t, s, config.ModeBlock, func(c *config.Config) { c.FailClosed = false; c.FieldOverflow = policy })
			body := strings.Repeat(`{"a":`, 1030) + `0` + strings.Repeat(`}`, 1030)
			p := payload("POST", "/api?q="+q("1' OR 1=1--"), body, withCType("application/json"))
			code, h := callSniff(t, s, p)
			if code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "403" || !strings.HasPrefix(h.Get("X-Zoraxy-Deny-Reason"), "waf-942") {
				t.Fatalf("URL attack lost to fail-open parser resource policy: %d %v", code, h)
			}
			list := s.Events().List(events.Filter{Action: events.ActionBlocked})
			if len(list) == 0 || list[0].InspectionLimit != "json_depth" || list[0].LimitAction != "blocked" || list[0].Coverage != "partial" {
				t.Fatalf("denial must retain resource/coverage metadata: %+v", list)
			}
		})
	}
}
