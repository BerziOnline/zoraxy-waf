package service

import (
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/profiles"
)

func TestContextAndObservePath(t *testing.T) {
	c := config.Default()
	p, _ := profiles.Get("mattermost")
	c.Hosts["chat.home.example"] = config.HostOverride{Mode: config.ModeLearn, Profiles: []config.AppliedProfile{{ID: "mattermost", Version: p.Version}}}
	if findingAppContext(c, "chat.home.example", "/api/v4/posts") != "mattermost" {
		t.Fatal("applied host/path not recognized")
	}
	for _, scope := range [][2]string{{"other.home.example", "/api/v4/posts"}, {"chat.home.example", "/unrelated"}} {
		if findingAppContext(c, scope[0], scope[1]) != "" {
			t.Fatal("context escaped applied host/path")
		}
	}
	s := newSvc(t, Options{MaintenanceEvery: -1})
	now := time.Now()
	ev := events.Event{Time: now, Host: "chat.home.example", Method: "POST", Path: "/api/v4/posts", ClientIP: "198.51.100.1", Matches: []engine.Match{{RuleID: 942100, Targets: []string{"ARGS_NAMES:json.message"}}}}
	s.learn.Record(ev.Host, ev, true)
	check := func(want bool) {
		t.Helper()
		rows, _ := s.HostStatuses(0)
		for _, h := range rows {
			if h.Host == ev.Host {
				if len(h.Findings) != 1 || h.Findings[0].RecurringLoginPath != want {
					t.Fatal("ObservePath not propagated", h.Findings)
				}
				return
			}
		}
		t.Fatal("host missing")
	}
	check(false)
	s.learn.ObservePath(ev.Host, "/other", true, now)
	s.learn.ObservePath(ev.Host, "/other", true, now)
	check(false)
	s.learn.ObservePath(ev.Host, ev.Path, true, now)
	check(false)
	s.learn.ObservePath(ev.Host, ev.Path, true, now)
	check(false) // the finding's own login must not satisfy recurrence
	s.learn.ObservePath(ev.Host, ev.Path, true, now)
	check(true)
}

func TestEvidenceConservative(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	f := learning.Finding{Method: "POST", Path: "/api/ping", FirstSeen: now, LastSeen: now, Rules: []learning.Rule{{ID: 920420}}}
	ev := events.Event{Time: now, Method: f.Method, Path: f.Path, ClientIP: "2001:db8:1::1", Matches: []engine.Match{{RuleID: 920420, Targets: []string{"REQUEST_HEADERS:Content-Type", "TX:content_type"}}, {RuleID: 949110}}}
	got := findingEvidence(f, []events.Event{ev})
	if !got.ProtocolOnly {
		t.Error("evaluation/TX variables must not invalidate real whole-request protocol evidence")
	}
	ev2 := ev
	ev2.ClientIP = "2001:db8:1::2"
	got = findingEvidence(f, []events.Event{ev, ev2})
	if got.Clients != 1 {
		t.Error("IPv6 /64 must count once", got.Clients)
	}
	f.Rules = []learning.Rule{{ID: 949110}}
	ev.Matches = []engine.Match{{RuleID: 949110}}
	got = findingEvidence(f, []events.Event{ev})
	if got.NameOnly || got.PlainNames || got.ProtocolOnly {
		t.Error("non-detection evidence cannot be reassuring")
	}
}
