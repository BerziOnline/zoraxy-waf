package service

import (
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

// Mattermost 5 lets "mark as unread" through when its body
// is valid JSON (content-type label text/plain), yet the decision said nothing
// about it. The variant never resolves the finding ("nothing
// seen since" is no proof, a graduated host never reopens it); the decision
// names the profile so "Keep blocking" is a one-click answer. Once a request
// was seen after the variant came into force, the hint disappears.
func TestProtocolVariantNamesTheProfileInTheDecision(t *testing.T) {
	s, ck := learningService(t, 7)
	host, path := "mm.example", "/api/v4/users/abcdefghijklmnopqrstuvwxyz/posts/zyxwvutsrqponmlkjihgfedcba/set_unread"
	seen := func() {
		ev := events.Event{Time: ck.Now(), Host: host, Method: "POST", Path: path, ClientIP: "198.51.100.1", AnomalyScore: 5, Matches: []engine.Match{{RuleID: 920420, Targets: []string{"REQUEST_HEADERS:Content-Type"}}}}
		s.learn.Record(host, ev, true)
	}
	seen()
	one := func() FindingView {
		t.Helper()
		st := status(t, s, host)
		if len(st.Findings) != 1 {
			t.Fatalf("findings: %+v", st.Findings)
		}
		return st.Findings[0]
	}
	if f := one(); f.Status != "open" || f.Path != "/api/v4/users/*/posts/*/set_unread" {
		t.Fatalf("before the variant: %+v", f)
	}
	ck.Add(time.Minute)
	variant := config.Exception{ID: "p1", RuleID: 920420, Host: host, ExactHost: true, Method: "POST", Path: "/api/v4/users/*/posts/*/set_unread", PathSyntax: 2, Protocol: "body-form", Reason: "Mattermost marks a post unread with JSON labelled text/plain.", Source: "profile:mattermost@5", CreatedAt: ck.Now(), ExpiresAt: ck.Now().Add(365 * 24 * time.Hour)}
	if _, err := s.Apply(func(c *config.Config) error { c.Exceptions = append(c.Exceptions, variant); return nil }); err != nil {
		t.Fatal(err)
	}
	f := one()
	if f.Status != "open" || f.RuleResolved[0] || f.HandledBy != "Mattermost" || f.HandledVariant != "body-form" {
		t.Fatalf("variant in force, nothing seen since: %+v", f)
	}
	if st := status(t, s, host); st.Open != 1 {
		t.Fatalf("a variant must not resolve the decision: open %d", st.Open)
	}
	// Only Coraza applies exceptions.
	if _, err := s.Apply(func(c *config.Config) error { c.Engine = config.EngineCrowdSec; return nil }); err == nil {
		if f := one(); f.HandledBy != "" {
			t.Fatalf("hint without an engine that applies exceptions: %+v", f)
		}
		if _, err := s.Apply(func(c *config.Config) error { c.Engine = config.EngineCoraza; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	// A request seen after the variant did not fit it: no hint any more.
	ck.Add(time.Hour)
	seen()
	if f := one(); f.Status != "open" || f.HandledBy != "" {
		t.Fatalf("seen again after the variant: %+v", f)
	}
	// A variant for another path or rule decides nothing.
	if _, err := s.Apply(func(c *config.Config) error {
		c.Exceptions[len(c.Exceptions)-1].Path = "/api/v4/users/*/posts/*/other"
		c.Exceptions[len(c.Exceptions)-1].CreatedAt = ck.Now().Add(time.Minute)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if f := one(); f.Status != "open" || f.HandledBy != "" {
		t.Fatalf("other path named: %+v", f)
	}
}
