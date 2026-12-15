package service

import (
	"testing"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
)

func TestSuggestedMethodOnlyPassesOnItsExactHostAndAddress(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock)
	put := func(host, path string) ipcResp {
		return callInspect(t, s, payload("PUT", path, `{"note":"draft"}`, withHost(host, "forms.example"), withJSON))
	}
	r := put("forms.example", "/draft")
	if r.result.Action != "deny" {
		t.Fatal(r)
	}
	ev, _ := s.Events().Get(r.result.EventID)
	parts := events.Suggest(ev)
	if len(parts) != 1 || parts[0].RuleID != config.MethodRuleID {
		t.Fatal(parts)
	}
	p := parts[0]
	_, err := s.Apply(func(c *config.Config) error {
		c.Exceptions = append(c.Exceptions, config.Exception{ID: "method", RuleID: p.RuleID, ExactHost: p.ExactHost, PathSyntax: p.PathSyntax, Method: p.Method, Host: p.Host, Path: p.Path, Reason: "Update draft", CreatedAt: s.Now(), ExpiresAt: s.Now().Add(config.DefaultExceptionLife)})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if put("forms.example", "/draft").result.Action != "allow" || put("forms.example", "/elsewhere").result.Action != "deny" || put("alias.example", "/draft").result.Action != "deny" {
		t.Fatal("wrong method scope")
	}
}
