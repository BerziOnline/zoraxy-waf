package service

import (
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/zoraxy"
)

func TestAliasWritersCopyLimitsButNotRouteProfileDecisions(t *testing.T) {
	const route, alias = "app.example", "mobile.example"
	for _, operation := range []string{"apply profile", "dismiss profile", "restart learning", "finish learning"} {
		t.Run(operation, func(t *testing.T) {
			s, ck := learningService(t, 7)
			s.SetRouteSource(&fakeRoutes{routes: []zoraxy.Route{{Host: route, Aliases: []string{alias}, Protected: true, Tags: []string{"waf"}}}, tags: []string{"waf"}})
			s.RefreshRoutes(t.Context())
			setMode(t, s, config.ModeLearn, func(c *config.Config) {
				c.Hosts[route] = config.HostOverride{Mode: "inherit", MaxBodyKB: 48, Profiles: []config.AppliedProfile{{ID: "immich", Version: 1}}, DismissedProfiles: []string{"authentik"}}
			})
			rev := s.Current().Revision
			var err error
			switch operation {
			case "apply profile":
				_, err = s.ApplyProfile(alias, "mattermost", true, rev)
			case "dismiss profile":
				_, err = s.DismissProfile(alias, "mattermost", rev)
			case "restart learning":
				_, err = s.RestartLearning(alias)
			case "finish learning":
				s.learn.Observe(alias, ck.Now())
				ck.Add(8 * 24 * time.Hour)
				done := s.LearningTick()
				if len(done) != 1 || done[0] != alias {
					t.Fatal(done)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			c := s.Current()
			h := c.Hosts[alias]
			if h.MaxBodyKB != 48 || len(c.Hosts[route].Profiles) != 1 || len(c.Hosts[route].DismissedProfiles) != 1 {
				t.Fatal(c.Hosts)
			}
			if operation == "apply profile" {
				if len(h.Profiles) != 1 || h.Profiles[0].ID != "mattermost" {
					t.Fatal(h.Profiles)
				}
			} else if len(h.Profiles) != 0 {
				t.Fatal(h.Profiles)
			}
			if operation == "dismiss profile" {
				if len(h.DismissedProfiles) != 1 || h.DismissedProfiles[0] != "mattermost" {
					t.Fatal(h.DismissedProfiles)
				}
			} else if len(h.DismissedProfiles) != 0 {
				t.Fatal(h.DismissedProfiles)
			}
		})
	}
}
