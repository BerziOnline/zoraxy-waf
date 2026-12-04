package service

import (
	"fmt"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
)

// A finding counts as resolved exactly as long as its exception is in force:
// past the date only with "keep expired exceptions applying".
func TestFindingFollowsTheExpirySetting(t *testing.T) {
	ck := newClock()
	s := newSvc(t, Options{Now: ck.Now})
	setMode(t, s, config.ModeLearn)
	callInspect(t, s, payload("GET", "/search?q="+q("<script>alert(1)</script>"), "", withHost("app.example", ""), withLogin()))
	st := status(t, s, "app.example")
	if st.Open != 1 {
		t.Fatalf("fixture: one open finding, got %+v", st.Findings)
	}
	if _, err := s.Apply(func(c *config.Config) error {
		for _, r := range st.Findings[0].Rules {
			c.Exceptions = append(c.Exceptions, config.Exception{ID: fmt.Sprintf("x%d", r.ID), RuleID: r.ID, Host: "app.example", Path: "/search", Argument: r.Argument, Reason: "test", CreatedAt: ck.Now(), ExpiresAt: ck.Now().Add(time.Hour)})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if status(t, s, "app.example").Open != 0 {
		t.Fatal("the exception must resolve the finding")
	}
	ck.Add(2 * time.Hour)
	if status(t, s, "app.example").Open != 0 {
		t.Fatal("keep: an expired exception still resolves its finding")
	}
	if _, err := s.Apply(func(c *config.Config) error { c.ExpiredExceptions = config.ExpiredDisable; return nil }); err != nil {
		t.Fatal(err)
	}
	if status(t, s, "app.example").Open != 1 {
		t.Fatal("disable: the finding is open again once the exception has expired")
	}
}

// A profile applies with one year. On a re-apply every line the host already
// has keeps its own expiry (a date the admin set, or never); a restored line
// and a line past its date get one year.
func TestProfileReapplyKeepsEachLinesExpiry(t *testing.T) {
	ck := newClock()
	s := newSvc(t, Options{Now: ck.Now})
	setMode(t, s, config.ModeLearn)
	const host = "chat.example.test"
	c, err := s.ApplyProfile(host, "mattermost", true, s.Current().Revision)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Exceptions) < 4 {
		t.Fatalf("fixture: the profile needs at least four lines, has %d", len(c.Exceptions))
	}
	for _, e := range c.Exceptions {
		if e.NoExpiry || e.ExpiresAt.Sub(e.CreatedAt) != 365*24*time.Hour {
			t.Fatalf("a profile applies with one year: %+v", e)
		}
	}
	if pr, _ := s.PreviewProfile(host, "mattermost"); !pr.Unchanged {
		t.Fatal("precondition: a fresh copy is unchanged")
	}
	// The admin: line 0 removed, line 1 never, line 2 three years, line 3 thirty days; the rest untouched.
	removed, never, long, short := c.Exceptions[0], c.Exceptions[1].ID, c.Exceptions[2].ID, c.Exceptions[3].ID
	longUntil, shortUntil := ck.Now().Add(3*365*24*time.Hour), ck.Now().Add(30*24*time.Hour)
	if _, err := s.Apply(func(c *config.Config) error {
		c.Exceptions = c.Exceptions[1:]
		for i := range c.Exceptions {
			switch c.Exceptions[i].ID {
			case never:
				c.Exceptions[i].NoExpiry, c.Exceptions[i].ExpiresAt = true, time.Time{}
			case long:
				c.Exceptions[i].ExpiresAt = longUntil
			case short:
				c.Exceptions[i].ExpiresAt = shortUntil
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ck.Add(10 * 24 * time.Hour)
	pr, _ := s.PreviewProfile(host, "mattermost")
	if pr.Unchanged {
		t.Fatal("a removed line makes the profile modified")
	}
	before := map[string]config.Exception{}
	for _, e := range pr.Removed {
		before[e.ID] = e
	}
	c, err = s.ApplyProfile(host, "mattermost", true, s.Current().Revision)
	if err != nil {
		t.Fatal(err)
	}
	find := func(old config.Exception) config.Exception {
		for _, e := range c.Exceptions {
			if sameScope(e, old) {
				return e
			}
		}
		t.Fatalf("line missing after re-apply: %+v", old)
		return config.Exception{}
	}
	if e := find(removed); e.NoExpiry || e.ExpiresAt.Sub(ck.Now()) != 365*24*time.Hour {
		t.Fatalf("a restored line gets one year, nothing longer: %+v", e)
	}
	if e := find(before[never]); !e.NoExpiry || !e.ExpiresAt.IsZero() {
		t.Fatalf("never must stay never: %+v", e)
	}
	if e := find(before[long]); e.NoExpiry || !e.ExpiresAt.Equal(longUntil) {
		t.Fatalf("a longer date must stay: %+v", e)
	}
	if e := find(before[short]); e.NoExpiry || !e.ExpiresAt.Equal(shortUntil) {
		t.Fatalf("a shorter date must not be extended by a re-apply: %+v", e)
	}
	// A changed expiry alone is the admin's choice, not a modified profile.
	if pr, _ = s.PreviewProfile(host, "mattermost"); !pr.Unchanged {
		t.Fatal("after the re-apply the profile is unchanged, whatever the expiries")
	}
}

// Re-applying must not quietly renew a line that is past its date and still
// applies: it stays marked for review, with its creation date. Once expired
// lines stop applying, the re-apply the admin is offered gives them a year.
func TestProfileReapplyDoesNotRenewAnExpiredLineThatStillApplies(t *testing.T) {
	ck := newClock()
	s := newSvc(t, Options{Now: ck.Now})
	setMode(t, s, config.ModeLearn)
	const host = "chat.example.test"
	c, err := s.ApplyProfile(host, "mattermost", true, s.Current().Revision)
	if err != nil {
		t.Fatal(err)
	}
	created, until := c.Exceptions[1].CreatedAt, c.Exceptions[1].ExpiresAt
	ck.Add(366 * 24 * time.Hour) // every line is past its date; keep: all still apply
	if _, err := s.Apply(func(c *config.Config) error { c.Exceptions = c.Exceptions[1:]; return nil }); err != nil {
		t.Fatal(err)
	}
	c, err = s.ApplyProfile(host, "mattermost", true, s.Current().Revision)
	if err != nil {
		t.Fatal(err)
	}
	fresh, old := 0, 0
	for _, e := range c.Exceptions {
		switch {
		case e.ExpiresAt.Equal(until) && e.CreatedAt.Equal(created):
			old++
		case e.ExpiresAt.Sub(ck.Now()) == 365*24*time.Hour:
			fresh++
		default:
			t.Fatalf("unexpected expiry after re-apply: %+v", e)
		}
	}
	if fresh != 1 || old != len(c.Exceptions)-1 {
		t.Fatalf("keep: only the restored line gets a year, the expired ones stay as they were: fresh=%d old=%d", fresh, old)
	}
	if _, err := s.Apply(func(c *config.Config) error { c.ExpiredExceptions = config.ExpiredDisable; return nil }); err != nil {
		t.Fatal(err)
	}
	c, err = s.ApplyProfile(host, "mattermost", true, s.Current().Revision)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range c.Exceptions {
		if e.Expired(ck.Now()) {
			t.Fatalf("disable: the offered re-apply renews the lines that stopped applying: %+v", e)
		}
	}
}

// An expired profile copy: unchanged while it still applies (keep), offered
// for re-apply once its rules check again (disable).
func TestExpiredProfileCopyIsModifiedOnlyWhenItStopsApplying(t *testing.T) {
	ck := newClock()
	s := newSvc(t, Options{Now: ck.Now})
	setMode(t, s, config.ModeLearn)
	const host = "chat.example.test"
	if _, err := s.ApplyProfile(host, "mattermost", true, s.Current().Revision); err != nil {
		t.Fatal(err)
	}
	ck.Add(366 * 24 * time.Hour)
	if pr, _ := s.PreviewProfile(host, "mattermost"); !pr.Unchanged {
		t.Fatal("keep: an expired copy still applies and is unchanged")
	}
	if _, err := s.Apply(func(c *config.Config) error { c.ExpiredExceptions = config.ExpiredDisable; return nil }); err != nil {
		t.Fatal(err)
	}
	if pr, _ := s.PreviewProfile(host, "mattermost"); pr.Unchanged {
		t.Fatal("disable: an expired copy no longer applies; re-applying must be offered")
	}
}
