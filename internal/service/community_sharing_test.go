package service

import (
	"fmt"
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/learning"
)

func TestSixteenFindingSharing(t *testing.T) {
	rows := []struct {
		service, method, path, field string
		rules                        []int
	}{
		{"authentik", "GET", "/if/flow/*/", "next", []int{942100}},
		{"authentik", "GET", "/application/o/authorize/", "redirect_uri", []int{942100}},
		{"immich", "POST", "/api/download/info", "json.archiveSize", []int{942220}},
		{"immich", "GET", "/api/activities", "", []int{920420}},
		{"immich", "POST", "/api/auth/validateToken", "", []int{920180, 920420}},
		{"immich", "GET", "/api/server/config", "", []int{920420}},
		{"immich", "GET", "/api/server/features", "", []int{920420}},
		{"immich", "GET", "/api/users/me/preferences", "", []int{920420}},
		{"immich", "GET", "/api/users/me", "", []int{920420}},
		{"mattermost", "POST", "/api/v4/users/*/posts/*/set_unread", "", []int{920420}},
		{"mattermost", "POST", "/plugins/focalboard/api/v2/boards/*/blocks", "json.0.title", []int{932370}},
		{"mattermost", "POST", "/api/v4/teams/*/files/search", "json.terms", []int{932370}},
		{"mattermost", "POST", "/api/v4/teams/*/posts/search", "json.terms", []int{932370}},
		{"mattermost", "PUT", "/api/v4/posts/*/patch", "json.message", []int{942151, 932340, 932235}},
		{"mattermost", "PATCH", "/plugins/focalboard/api/v2/boards/*/blocks/*", "json.title", []int{932370}},
		{"mattermost", "POST", "/api/v4/posts", "json.message", []int{932125, 932380, 933210, 932235, 932230, 932250, 942151, 930120}},
	}
	s := newSvc(t, Options{MaintenanceEvery: -1})
	for i, row := range rows {
		t.Run(fmt.Sprintf("%02d-%s", i+1, row.path), func(t *testing.T) {
			f := learning.Finding{Method: row.method, Path: row.path}
			for _, id := range row.rules {
				ex := config.Exception{ID: "finding", Host: "private.example", Method: f.Method, Path: ExceptionPath(f.Path), Argument: row.field, RuleID: id, Reason: "Private local reason never sent", CreatedAt: s.Now(), NoExpiry: true}
				// Real clients label these requests text/plain; sharing needs no label.
				_, err := s.Apply(func(c *config.Config) error { c.Exceptions = []config.Exception{ex}; return nil })
				if err != nil {
					t.Fatal(err)
				}
				p, err := s.PreviewShare(ex.ID, row.service)
				if err != nil {
					t.Errorf("rule %d: %v", id, err)
					continue
				}
				q, err := community.ParseProposal([]byte(p.Body))
				if err != nil {
					t.Fatal(err)
				}
				if q.Path != row.path {
					t.Fatalf("path widened %q", q.Path)
				}
				if strings.Contains(p.Body, "private") {
					t.Fatal("private data")
				}
				t.Logf("FINDING %02d RULE %d: %s", i+1, id, p.Body)
			}
		})
	}
}
