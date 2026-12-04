package service

import (
	"context"
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	corazaengine "zoraxy-waf-plugin/internal/engine/coraza"
)

type pathProbe struct {
	engine.Engine
	seen chan engine.Options
}

func (p pathProbe) Inspect(ctx context.Context, r *engine.Request, o engine.Options) (engine.Decision, error) {
	p.seen <- o
	return p.Engine.Inspect(ctx, r, o)
}
func TestPlaceholderActualInspectionPath(t *testing.T) {
	seen := make(chan engine.Options, 1)
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) {
		e, err := corazaengine.New([]int{1}, 5)
		return pathProbe{e, seen}, err
	}})
	setMode(t, s, config.ModeBlock, func(c *config.Config) {
		c.Exceptions = []config.Exception{{ID: "seg", RuleID: 942100, Host: "shop.example", Method: "GET", Path: "/a/*/b", Argument: "q", CreatedAt: s.Now(), NoExpiry: true, Reason: "Synthetic test scope"}}
	})
	for _, tc := range []struct {
		uri   string
		match bool
	}{
		{"/a/x/b", true}, {"/a/x/b?secret=123", true}, {"/a/%2F/b", false}, {"/a/../b", false}, {"/a/./b", false}, {"/a/%5C/b", false}, {"/a/x%2Ey/b", false},
		{"/a//b", false}, {"/a/x/y/b", false}, {"/a/b", false}, {"/a/x/b/", false}, {"/A/x/b", false}, {"/a/x/b/c", false},
		{"/a/" + strings.Repeat("x", 4096) + "/b", true},
	} {
		r := callInspect(t, s, payload("GET", tc.uri, ""))
		if r.code != 200 {
			t.Fatalf("%.80s: %s", tc.uri, r.raw)
		}
		o := <-seen
		if (len(o.Exclusions) == 1) != tc.match {
			t.Fatalf("%.80s: %+v", tc.uri, o.Exclusions)
		}
	}
}
