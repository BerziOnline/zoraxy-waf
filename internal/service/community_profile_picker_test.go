package service

import (
	"testing"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
)

func TestShieldRealExampleAndMultipleProfilePicker(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Community: &community.OperatorSettings{BrokerURL: "https://broker.invalid/v1/proposals"}})
	_, err := s.Apply(func(c *config.Config) error {
		c.Hosts["photos.example"] = config.HostOverride{Mode: config.ModeInherit, Profiles: []config.AppliedProfile{{ID: "immich", Version: 2}}}
		c.Exceptions = []config.Exception{{ID: "example", Host: "photos.example", Method: "POST", Path: "/api/auth/validateToken", RuleID: 920180, CreatedAt: s.Now(), NoExpiry: true, Reason: "Public documentation example"}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	preview, err := s.PreviewShare("example", "")
	if err != nil {
		t.Fatal(err)
	}
	example, exampleErr := CommunityExample()
	if exampleErr != nil {
		t.Fatal(exampleErr)
	}
	if example.Body != preview.Body || example.Fingerprint != preview.Fingerprint {
		t.Fatal("fixture is not the real PreviewShare bytes")
	}
	_, err = s.Apply(func(c *config.Config) error {
		h := c.Hosts["photos.example"]
		h.Profiles = append(h.Profiles, config.AppliedProfile{ID: "mattermost", Version: 3})
		c.Hosts["photos.example"] = h
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	st := s.Community().Status()
	if len(st.Entries) != 1 || st.Entries[0].State != "local" || len(st.Entries[0].Services) != 2 {
		t.Fatal("ambiguous app not optional", st.Entries)
	}
	if err := s.ChooseShield("example", community.ShieldChoice{Service: "authentik"}); err == nil {
		t.Fatal("picker escaped applied profiles")
	}
	if err := s.ChooseShield("example", community.ShieldChoice{Service: "mattermost"}); err != nil {
		t.Fatal(err)
	}
	if s.Community().Status().Entries[0].Proposal.Service != "mattermost" {
		t.Fatal("picker not applied")
	}
	if err := s.ChooseShield("example", community.ShieldChoice{Service: "mattermost", Excluded: true}); err != nil {
		t.Fatal(err)
	}
	_, err = s.Apply(func(c *config.Config) error { c.Exceptions[0].Path = "/api/edited"; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if !s.Community().Status().Entries[0].Excluded {
		t.Fatal("edit reversed Don't share")
	}
}
