package service

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

func TestShieldSavedExceptionsAndProfileExclusion(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Community: &community.OperatorSettings{BrokerURL: "https://broker.invalid/v1/proposals"}})
	_, err := s.Apply(func(c *config.Config) error {
		c.Hosts["photos.example"] = config.HostOverride{Mode: config.ModeInherit, Profiles: []config.AppliedProfile{{ID: "immich", Version: 2, ExceptionIDs: []string{"profile"}}}}
		for _, id := range []string{"manual", "finding", "event", "profile", "unknown"} {
			ex := config.Exception{ID: id, Host: "photos.example", RuleID: 920180, Method: "POST", Path: "/api/auth/validateToken", Reason: "Synthetic local exception", CreatedAt: s.Now(), NoExpiry: true}
			if id == "profile" {
				ex.Source = "profile:immich@2"
				ex.Path = "/api/profile-only"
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

func TestShieldProfileVersionRespectsSanitizedHideChoice(t *testing.T) {
	const host = "photos.example"
	const basePath = "/api/*/view"
	for _, tc := range []struct {
		name, path, state string
		segment           int
	}{
		{"already-masked", basePath, "sent", 2},
		{"newly-masked", "/api/*/*", "pending", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			clock := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
			var original community.QueueEntry
			var updateWhileSending func()
			s := newSvc(t, Options{
				MaintenanceEvery: -1,
				Build:            func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil },
				Community: &community.OperatorSettings{
					BrokerURL: "https://broker.invalid/v1/proposals", Clock: func() time.Time { return clock },
				},
				CommunityTransport: reviewTransport(func(r *http.Request) (*http.Response, error) {
					defer r.Body.Close()
					if body, err := io.ReadAll(r.Body); err != nil || string(body) != original.Body {
						t.Fatalf("expected the original v5 proposal on the wire: %s (%v)", body, err)
					}
					updateWhileSending()
					body := fmt.Sprintf(`{"schema":"waf-profile-receipt/v1","fingerprint":%q}`, original.Fingerprint)
					return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader(body))}, nil
				}),
			})
			entry := func() community.QueueEntry {
				t.Helper()
				entries := s.community.Status().Entries
				if len(entries) != 1 {
					t.Fatalf("expected one Shield entry, got %d", len(entries))
				}
				return entries[0]
			}
			setMode(t, s, config.ModeReport, func(c *config.Config) {
				c.Hosts[host] = config.HostOverride{Mode: config.ModeInherit, Profiles: []config.AppliedProfile{{ID: "immich", Version: 5}}}
				c.Exceptions = []config.Exception{{ID: "one", Host: host, RuleID: 942151, Method: "POST", Argument: "json.title",
					Path: "/api/550e8400-e29b-41d4-a716-446655440000/view", Reason: "Synthetic exception", CreatedAt: s.Now(), NoExpiry: true}}
			})
			if err := s.runShield(ctx, false); err != nil {
				t.Fatal(err)
			}
			original = entry()
			if original.State != "pending" || original.Proposal.ProfileVersion != 5 || original.Proposal.Path != basePath || original.Next == 0 {
				t.Fatalf("expected a scheduled v5 proposal with an automatically masked UUID: %+v", original)
			}
			clock = time.Unix(original.Next, 0).UTC()
			var updated community.QueueEntry
			updateWhileSending = func() {
				if _, err := s.Apply(func(c *config.Config) error {
					c.Hosts[host].Profiles[0].Version = 14
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				// Sent entries cannot be edited; choose Hide before the v5 receipt arrives.
				if err := s.ChooseShield(original.ExceptionID, community.ShieldChoice{Hide: []int{tc.segment}}); err != nil {
					t.Fatal(err)
				}
				updated = entry()
				if updated.State != "pending" || updated.Proposal.ProfileVersion != 14 || updated.Proposal.Path != tc.path || updated.Revision != original.Revision {
					t.Fatalf("expected pending v14 with path %q and the original revision: %+v", tc.path, updated)
				}
			}
			if err := s.runShield(ctx, true); err != nil {
				t.Fatal(err)
			}
			got := entry()
			if got.Choice == nil || !slices.Equal(got.Choice.Hide, []int{tc.segment}) || got.State != tc.state {
				t.Fatalf("expected persisted Hide %d and state %q: %+v", tc.segment, tc.state, got)
			}
			if tc.state == "sent" {
				if got.Fingerprint != original.Fingerprint || got.Body != original.Body || got.LastSent != original.Fingerprint || got.Next != 0 {
					t.Fatalf("hiding an already masked segment must keep the original receipt and bytes: %+v", got)
				}
			} else if got.Fingerprint != updated.Fingerprint || got.Body != updated.Body || got.Next == 0 {
				t.Fatalf("hiding a new segment must leave the updated v14 pattern scheduled: %+v", got)
			}
		})
	}
}

func TestShieldKeepsExceptionsAlreadyInAppliedProfileLocal(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Community: &community.OperatorSettings{BrokerURL: "https://broker.invalid/v1/proposals"}})
	const host = "login.example"
	const service = "authentik"
	const version = 6
	const concrete = "/if/flow/default-authentication-flow/"
	const wildcard = "/if/flow/*/"
	cases := []struct {
		id, host, path, wantPath string
		rule                     int
		hide                     []int
		covered                  bool
	}{
		{"covered", host, concrete, wildcard, 942151, nil, true},
		{"different-path", host, "/if/admin/signin/", "/if/admin/signin/", 942151, nil, false},
		{"different-rule", host, concrete, wildcard, 942150, nil, false},
		{"different-host", "other.example", concrete, wildcard, 942151, nil, false},
		{"covered-after-hiding", host, "/if/flow/readable/", wildcard, 942151, []int{3}, true},
		{"profile-literal-not-hidden", host, "/if/check/other/", "/if/check/*/", 942151, []int{3}, false},
	}
	base := config.Exception{Method: "POST", Argument: "json.title", Reason: "Synthetic exception", CreatedAt: s.Now(), NoExpiry: true}
	_, err := s.Apply(func(c *config.Config) error {
		c.Hosts[host] = config.HostOverride{Mode: config.ModeInherit, Profiles: []config.AppliedProfile{{ID: service, Version: version, ExceptionIDs: []string{"profile", "profile-literal"}}}}
		c.Hosts["other.example"] = config.HostOverride{Mode: config.ModeInherit, Profiles: []config.AppliedProfile{{ID: service, Version: version}}}
		profile := base
		profile.ID, profile.Host, profile.Path, profile.RuleID = "profile", host, wildcard, 942151
		profile.Source, profile.PathSyntax = "profile:authentik@6", 2
		literal := profile
		literal.ID, literal.Path, literal.PathSyntax = "profile-literal", "/if/check/known/", 0
		c.Exceptions = append(c.Exceptions, profile, literal)
		for _, tc := range cases {
			ex := base
			ex.ID, ex.Host, ex.Path, ex.RuleID = tc.id, tc.host, tc.path, tc.rule
			c.Exceptions = append(c.Exceptions, ex)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		if tc.hide != nil {
			if err := s.ChooseShield(tc.id, community.ShieldChoice{Hide: tc.hide}); err != nil {
				t.Fatal(err)
			}
		}
	}
	entries := map[string]community.QueueEntry{}
	for _, entry := range s.Community().Status().Entries {
		entries[entry.ExceptionID] = entry
	}
	if len(entries) != len(cases) {
		t.Fatalf("got %d entries, want %d local exceptions", len(entries), len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			entry, ok := entries[tc.id]
			if !ok {
				t.Fatal("local exception missing from Shield")
			}
			if tc.covered {
				if entry.Reason != "Already in the app profile" || entry.State != "local" || entry.Fingerprint != "" || entry.Body != "" || entry.Proposal.Service != "" {
					t.Fatalf("covered exception must stay local without a proposal: %+v", entry)
				}
				return
			}
			p := entry.Proposal
			if entry.State != "pending" || entry.Reason != "" || entry.Fingerprint == "" || p.Service != service || p.ProfileVersion != version || p.Path != tc.wantPath || len(p.Rules) != 1 || p.Rules[0] != tc.rule {
				t.Fatalf("uncovered exception must still be offered: %+v", entry)
			}
		})
	}
}
