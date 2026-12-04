package service

import (
	"encoding/json"
	"testing"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/zoraxy"
)

func TestOwnHostPrivacy(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	s.routes.list = []zoraxy.Route{{Host: "mm.example.org", Aliases: []string{"login.private.co.uk"}}}
	for _, field := range []string{"json.hosts.MM.EXAMPLE.ORG", "json.hosts.example.org", "json.hosts.private.co.uk", "json.hosts.configured.test"} {
		_, err := s.Apply(func(c *config.Config) error {
			c.Hosts["app.configured.test"] = config.HostOverride{Mode: config.ModeInherit}
			c.Exceptions = []config.Exception{{ID: "privacy", Host: "app.local", Method: "POST", Path: "/api/view", Argument: field, RuleID: 942100, Reason: "Local privacy test", CreatedAt: s.Now(), NoExpiry: true}}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if p, err := s.PreviewShare("privacy", "mattermost"); err == nil {
			t.Errorf("field leaked %s", p.Body)
		}
		items := s.shieldCandidates(s.Current(), map[string]community.ShieldChoice{"privacy": {Service: "mattermost"}})
		if len(items) != 1 || items[0].Reason != "field name contains private data" {
			t.Errorf("automatic sharing did not keep private field local: %+v", items)
		}
	}
	// Common dotted fields must not be guessed to be domains just from their TLD.
	for _, field := range []string{"json.user.id", "json.message", "json.api.uk"} {
		_, err := s.Apply(func(c *config.Config) error {
			c.Exceptions[0].Argument = field
			c.Exceptions[0].Path = "/api/MM.EXAMPLE.ORG/view"
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.PreviewShare("privacy", "mattermost")
		if err != nil {
			t.Fatal(field, err)
		}
		q, err := community.ParseProposal([]byte(p.Body))
		if err != nil || q.Path != "/api/*/view" {
			t.Fatalf("path not hidden %s %v", p.Body, err)
		}
	}
}
func TestClassifySanitizedPath(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	for _, path := range []string{"/users/12345/view", "/users/*/view"} {
		_, err := s.Apply(func(c *config.Config) error {
			c.Exceptions = []config.Exception{{ID: "scope", Host: "app.local", Method: "GET", Path: path, RuleID: 920420, Reason: "Protocol test", CreatedAt: s.Now(), NoExpiry: true}}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.PreviewShare("scope", "immich")
		if err != nil {
			t.Error(err)
			continue
		}
		q, err := community.ParseProposal([]byte(p.Body))
		if err != nil || q.Path != "/users/*/view" || q.Protocol != "body-form" {
			t.Errorf("wrong scope %s %v", p.Body, err)
		}
	}
	// Manual hiding must also classify after hiding, not after the original path.
	_, err := s.Apply(func(c *config.Config) error { c.Exceptions[0].Path = "/users/member/view"; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.PreviewShare("scope", "immich", ShareOptions{Hide: []int{2}, MediaType: "application/json"}); err != nil {
		t.Error(err)
	}
}
func TestRefutedEmptyNonProtocolEndToEnd(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	_, err := s.Apply(func(c *config.Config) error {
		c.Exceptions = []config.Exception{{ID: "empty", Host: "app.local", Method: "POST", Path: "/api/view", RuleID: 942100, Reason: "Local exception", CreatedAt: s.Now(), NoExpiry: true}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.PreviewShare("empty", "mattermost"); err == nil {
		t.Fatal("preview accepted")
	}
	items := s.shieldCandidates(s.Current(), map[string]community.ShieldChoice{"empty": {Service: "mattermost"}})
	if len(items) != 1 || items[0].Reason != "pattern does not pass the privacy checks" {
		t.Fatalf("automatic sharing accepted invalid scope: %+v", items)
	}
	raw, _ := json.Marshal(community.Proposal{Schema: community.ProposalSchema, Service: "mattermost", Kind: "exception", Rules: []int{942100}, TargetClass: "sqli", Method: "POST", Path: "/api/view"})
	if _, err := community.ParseProposal(raw); err == nil {
		t.Fatal("wire accepted")
	}
}
func TestAppliedInteriorMarkedBeforeRestart(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	c, err := s.Apply(func(c *config.Config) error {
		c.Exceptions = []config.Exception{{ID: "new", Host: "app.local", Method: "POST", Path: "/api/*/view", Argument: "q", RuleID: 942100, Reason: "Local exception", CreatedAt: s.Now(), NoExpiry: true}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !c.Exceptions[0].MatchesScope("app.local", "", "POST", "/api/member/view") {
		t.Fatal("new exception inactive until restart")
	}
}
