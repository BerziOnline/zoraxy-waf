package service

import (
	"slices"
	"testing"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

func TestAppliedAppsWithoutCatalogue(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }, Community: &community.OperatorSettings{BrokerURL: "https://broker.invalid/v1/proposals"}})
	_, err := s.Apply(func(c *config.Config) error {
		c.Hosts["photos.example"] = config.HostOverride{Mode: config.ModeInherit, Profiles: []config.AppliedProfile{{ID: "community-one", Version: 2}, {ID: "community-two", Version: 3}}}
		c.Exceptions = []config.Exception{{ID: "photos-login", Host: "photos.example", Method: "POST", Path: "/api/auth/validateToken", RuleID: 920180, CreatedAt: s.Now(), NoExpiry: true, Reason: "test"}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	st := s.Community().Status()
	if len(st.Entries) != 1 || !slices.Equal(st.Entries[0].Services, []string{"community-one", "community-two"}) {
		t.Fatalf("applied apps missing: %+v", st.Entries)
	}
	if err := s.ChooseShield("photos-login", community.ShieldChoice{Service: "community-two"}); err != nil {
		t.Fatal(err)
	}
	if got := s.Community().Status().Entries[0]; got.Proposal.Service != "community-two" || got.Proposal.ProfileVersion != 3 {
		t.Fatal(got)
	}
}
func TestPersistedChoiceWithoutCatalogue(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }, Community: &community.OperatorSettings{BrokerURL: "https://broker.invalid/v1/proposals"}})
	_, err := s.Apply(func(c *config.Config) error {
		c.Exceptions = []config.Exception{{ID: "photos-login", Host: "photos.example", Method: "POST", Path: "/api/auth/validateToken", RuleID: 920180, CreatedAt: s.Now(), NoExpiry: true, Reason: "test"}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Community() // Seed a formerly validated catalogue choice through the durable choice API.
	if err := s.CommunityControl().ChooseShield("photos-login", community.ShieldChoice{Service: "community-one"}); err != nil {
		t.Fatal(err)
	}
	st := s.Community().Status()
	if st.Entries[0].Proposal.Service != "community-one" {
		t.Fatal("persisted choice silently invalidated", st.Entries[0])
	}
	if err := s.ChooseShield("photos-login", community.ShieldChoice{Service: "community-one", Excluded: true}); err != nil {
		t.Fatal("existing choice cannot be changed while catalogue unavailable", err)
	}
	if err := s.ChooseShield("photos-login", community.ShieldChoice{Service: "arbitrary-unknown"}); err == nil {
		t.Fatal("new unvalidated choice accepted")
	}
}
