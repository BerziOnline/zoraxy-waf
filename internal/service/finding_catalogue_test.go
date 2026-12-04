package service

import (
	"testing"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/profiles"
)

func TestCommunitySignal(t *testing.T) {
	h := HostStatus{Host: "sso.example", AppliedProfiles: []ProfileState{{AppliedProfile: config.AppliedProfile{ID: "authentik", Version: 1}}}}
	f := FindingView{Finding: learning.Finding{Method: "GET", Path: "/if/flow/*/", Rules: []learning.Rule{{ID: 942100, Argument: "state"}}}}
	cat := community.ClientStatus{CatalogueReady: true, CatalogueToken: "verified-test-token", Profiles: []profiles.Profile{{ID: "authentik", Name: "authentik", Exceptions: []profiles.Exception{{Method: "GET", Path: "/if/flow/*/", Argument: "state", Rules: []int{942100}}}}}}
	if got := findingCommunity(h, f, cat); got == nil || got.Service != "authentik" {
		t.Fatal(got)
	}
	cat.CatalogueReady = false
	if findingCommunity(h, f, cat) != nil {
		t.Fatal("unverified catalogue")
	}
	cat.CatalogueReady = true
	f.Rules[0].Argument = "password"
	if findingCommunity(h, f, cat) != nil {
		t.Fatal("wrong field")
	}
	f.Rules[0].Argument = "state"
	f.Method = "POST"
	if findingCommunity(h, f, cat) != nil {
		t.Fatal("wrong method")
	}
	f.Method = "GET"
	h.AppliedProfiles = nil
	if findingCommunity(h, f, cat) != nil {
		t.Fatal("unknown service")
	}
}
