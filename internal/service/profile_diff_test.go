package service

import (
	"slices"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/profiles"
)

// An update review lists what changes: lines new to the host, lines the new
// version no longer has, and lines that stay, never every line
// once as "remove" and once again as "after Apply".
func TestProfileUpdatePreviewSeparatesNewKeptAndDropped(t *testing.T) {
	s, _ := learningService(t, 7)
	host := "chat.example.test"
	if _, err := s.ApplyProfile(host, "mattermost", true, s.Current().Revision); err != nil {
		t.Fatal(err)
	}
	cur, _ := profiles.Get("mattermost")
	next := cur
	next.Version = cur.Version + 1
	next.Exceptions = slices.Clone(cur.Exceptions)
	gone := next.Exceptions[len(next.Exceptions)-1] // body-form line: one rule, no field
	next.Exceptions = next.Exceptions[:len(next.Exceptions)-1]
	added := profiles.Exception{Method: "POST", Path: "/api/v4/probe/new", Argument: "json.note", Rules: []int{942151}, TargetClass: "sqli", Reason: "New in the next version."}
	// Same rule and place as before, but a different protocol variant: that is a change, not "unchanged".
	changed := gone
	changed.Protocol = ""
	changed.Method = "GET"
	next.Exceptions = append(next.Exceptions, added, changed)

	now := s.opts.Now()
	pr := profilePreview(s.Current(), host, next, now)
	if pr.Unchanged || len(pr.Added) == 0 || len(pr.Removed) == 0 {
		t.Fatalf("not an update: %+v", pr)
	}
	scope := func(list []config.Exception, method, path string, rule int) int {
		n := 0
		for _, ex := range list {
			if ex.Method == method && ex.Path == path && ex.RuleID == rule {
				n++
			}
		}
		return n
	}
	if scope(pr.New, "POST", added.Path, 942151) != 1 || scope(pr.New, "GET", gone.Path, gone.Rules[0]) != 1 {
		t.Fatalf("new lines: %+v", pr.New)
	}
	if len(pr.Dropped) != 1 || pr.Dropped[0].Method != gone.Method || pr.Dropped[0].Path != gone.Path {
		t.Fatalf("dropped lines: %+v", pr.Dropped)
	}
	if len(pr.New)+len(pr.Kept) != len(pr.Added) || len(pr.Kept)+len(pr.Dropped) != len(pr.Removed) {
		t.Fatalf("new %d + kept %d != added %d, or kept + dropped %d != removed %d", len(pr.New), len(pr.Kept), len(pr.Added), len(pr.Dropped), len(pr.Removed))
	}
	for _, k := range pr.Kept {
		if !slices.ContainsFunc(pr.Removed, func(old config.Exception) bool { return sameScope(old, k) && old.Protocol == k.Protocol }) {
			t.Fatalf("kept line without its old line: %+v", k)
		}
	}

	// A line the host still has but that no longer applies (past its date,
	// expired lines switched off) applies again after the update: new, not kept.
	stale := s.Current()
	stale.ExpiredExceptions = config.ExpiredDisable
	for i := range stale.Exceptions {
		if stale.Exceptions[i].Host == host {
			stale.Exceptions[i].ExpiresAt = now.Add(-time.Hour)
			break
		}
	}
	pr = profilePreview(stale, host, next, now)
	if len(pr.New) < 2+1 {
		t.Fatalf("a line that stopped applying must count as new: %d new", len(pr.New))
	}

	// Nothing to show for an unchanged profile.
	pr = profilePreview(s.Current(), host, cur, now)
	if !pr.Unchanged || pr.New == nil || pr.Kept == nil || pr.Dropped == nil || len(pr.New)+len(pr.Kept)+len(pr.Dropped) != 0 {
		t.Fatalf("unchanged: %+v", pr)
	}
}
