package service

import (
	"testing"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
)

func TestShieldSavedExceptionsAndProfileExclusion(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Community: &community.OperatorSettings{BrokerURL: "https://broker.invalid/v1/proposals"}})
	_, err := s.Apply(func(c *config.Config) error {
		c.Hosts["photos.example"] = config.HostOverride{Mode: config.ModeInherit, Profiles: []config.AppliedProfile{{ID: "immich", Version: 2, ExceptionIDs: []string{"profile"}}}}
		for _, id := range []string{"manual", "finding", "event", "profile", "unknown"} {
			ex := config.Exception{ID: id, Host: "photos.example", RuleID: 920180, Method: "POST", Path: "/api/auth/validateToken", Reason: "Synthetic local exception", CreatedAt: s.Now(), NoExpiry: true}
			if id == "profile" {
				ex.Source = "profile:immich@2"
			}
			if id == "unknown" {
				ex.Host = "unknown.example"
			}
			c.Exceptions = append(c.Exceptions, ex)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	st := s.Community().Status()
	if !st.Enabled {
		t.Fatal("default OFF")
	}
	if len(st.Entries) != 4 {
		t.Fatalf("backfill/profile exclusion: %d", len(st.Entries))
	}
	for _, entry := range st.Entries {
		if entry.ExceptionID == "profile" {
			t.Fatal("profile queued")
		}
		if entry.ExceptionID == "unknown" {
			if entry.Reason != "App not recognised" {
				t.Fatal(entry)
			}
			continue
		}
		p, err := s.PreviewShare(entry.ExceptionID, "")
		if err != nil {
			t.Fatal(err)
		}
		wire, fp, err := community.Preview(entry.Proposal)
		if err != nil || string(wire) != p.Body || fp != p.Fingerprint {
			t.Fatal("automatic output differs from PreviewShare")
		}
	}
	if err := s.ChooseShield("unknown", community.ShieldChoice{Service: "immich"}); err != nil {
		t.Fatal(err)
	}
	for _, e := range s.Community().Status().Entries {
		if e.ExceptionID == "unknown" && e.Reason != "" {
			t.Fatal("picker did not queue", e)
		}
	}
	_, err = s.Apply(func(c *config.Config) error {
		c.Exceptions[0].Path = "/api/updated"
		c.Exceptions = c.Exceptions[:1]
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	st = s.Community().Status()
	if len(st.Entries) != 1 || st.Entries[0].Proposal.Path != "/api/updated" {
		t.Fatal("edit/delete stale", st.Entries)
	}
}
