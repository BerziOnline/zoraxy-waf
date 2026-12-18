package service

import (
	"errors"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/crsplugins"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/profiles"
)

// The attack test checks a catalogue entry only together with the lines its
// own app ships. Lines of two app profiles must therefore never meet on one
// host when one of them comes from the catalogue, in whichever order they are
// applied: otherwise one attack split over two service IDs is never tested.
func TestCommunityLinesNeverMeetAnotherAppProfileOnAHost(t *testing.T) {
	const host, elsewhere = "chat.example", "wiki.example"
	mm, _ := profiles.Get("mattermost")
	var ml profiles.Exception
	for _, x := range mm.Exceptions {
		if x.Argument != "" && x.TargetClass != profiles.ClassSecret {
			ml = x
			break
		}
	}
	if ml.Path == "" {
		t.Fatal("the Mattermost profile ships no field line")
	}
	future := func(s *Service) time.Time { return s.opts.Now().Add(30 * 24 * time.Hour) }
	line := func(s *Service, source, host, path, field string, expires time.Time) config.Exception {
		return config.Exception{ID: events.NewID(), RuleID: 942100, Host: host, Method: ml.Method, Path: path, Argument: field, Reason: "From the test.", Source: source, CreatedAt: s.opts.Now().UTC(), ExpiresAt: expires.UTC()}
	}
	add := func(s *Service, ex ...config.Exception) error {
		_, err := s.Apply(func(c *config.Config) error { c.Exceptions = append(c.Exceptions, ex...); return nil })
		return err
	}
	applyMM := func(s *Service) error {
		_, err := s.ApplyProfile(host, "mattermost", true, s.Current().Revision)
		return err
	}
	refused := func(t *testing.T, err error, what string) {
		t.Helper()
		var meet ProfilesMeetError
		if !errors.As(err, &meet) {
			t.Fatalf("%s must be refused because the lines meet: %v", what, err)
		}
		if !strings.Contains(err.Error(), host) || !strings.Contains(err.Error(), "examplechat") || !strings.Contains(err.Error(), ml.Path) {
			t.Fatalf("the refusal must name the host, both apps and the line: %v", err)
		}
	}

	t.Run("shipped profile after a community line", func(t *testing.T) {
		s, _ := learningService(t, 7)
		if err := add(s, line(s, "profile:examplechat@1", host, ml.Path, ml.Argument, future(s))); err != nil {
			t.Fatal(err)
		}
		pr, err := s.PreviewProfile(host, "mattermost")
		if err != nil || pr.Blocked == "" || !strings.Contains(pr.Blocked, "examplechat") {
			t.Fatalf("the review must say why Apply is not possible: %q %v", pr.Blocked, err)
		}
		refused(t, applyMM(s), "Mattermost after a community line")
		if len(s.Current().Hosts[host].Profiles) != 0 {
			t.Fatal("nothing may be applied")
		}
	})
	t.Run("community line after a shipped profile", func(t *testing.T) {
		s, _ := learningService(t, 7)
		if err := applyMM(s); err != nil {
			t.Fatal(err)
		}
		refused(t, add(s, line(s, "profile:examplechat@1", host, ml.Path, ml.Argument, future(s))), "a community line after Mattermost")
	})
	t.Run("an expired community line still counts", func(t *testing.T) {
		s, _ := learningService(t, 7)
		expired := line(s, "profile:examplechat@1", host, ml.Path, ml.Argument, s.opts.Now().Add(-time.Hour))
		expired.CreatedAt = expired.ExpiresAt.Add(-48 * time.Hour)
		if err := add(s, expired); err != nil {
			t.Fatal(err)
		}
		refused(t, applyMM(s), "Mattermost next to an expired community line")
	})
	t.Run("a whole-request community line meets every field", func(t *testing.T) {
		s, _ := learningService(t, 7)
		if err := applyMM(s); err != nil {
			t.Fatal(err)
		}
		refused(t, add(s, line(s, "profile:examplechat@1", host, ml.Path, "", future(s))), "a whole-request community line")
	})
	t.Run("two catalogue entries", func(t *testing.T) {
		s, _ := learningService(t, 7)
		if err := add(s, line(s, "profile:otherchat@2", host, ml.Path, ml.Argument, future(s))); err != nil {
			t.Fatal(err)
		}
		refused(t, add(s, line(s, "profile:examplechat@1", host, ml.Path, ml.Argument, future(s))), "a second catalogue entry on the same field")
	})
	t.Run("lines that do not meet are fine", func(t *testing.T) {
		s, _ := learningService(t, 7)
		if err := applyMM(s); err != nil {
			t.Fatal(err)
		}
		for _, ex := range []config.Exception{
			line(s, "profile:examplechat@1", elsewhere, ml.Path, ml.Argument, future(s)),        // another host
			line(s, "profile:examplechat@1", host, "/examplechat/only", ml.Argument, future(s)), // another path
			line(s, "profile:examplechat@1", host, ml.Path, "examplechat_note", future(s)),      // another field
			line(s, "profile:mattermost@99", host, ml.Path, ml.Argument, future(s)),             // the app's own catalogue line: tested together
			line(s, "", host, ml.Path, ml.Argument, future(s)),                                  // the admin's own line
		} {
			if err := add(s, ex); err != nil {
				t.Fatalf("%s %s %q (%s): %v", ex.Host, ex.Path, ex.Argument, ex.Source, err)
			}
		}
		pr, err := s.PreviewProfile(elsewhere, "mattermost")
		if err != nil || pr.Blocked == "" {
			t.Fatalf("Mattermost on the other host meets the community line there: %q %v", pr.Blocked, err)
		}
	})
}

// A meeting that already exists (applied before the plugin checked this) never
// blocks an unrelated change; only a change that makes lines meet is refused.
func TestExistingMeetingDoesNotBlockOtherChanges(t *testing.T) {
	mm, _ := profiles.Get("mattermost")
	ml := mm.Exceptions[0]
	shipped := config.Exception{ID: "a", RuleID: ml.Rules[0], Host: "chat.example", Method: ml.Method, Path: ml.Path, Argument: ml.Argument, Source: "profile:mattermost@1"}
	if ml.TargetClass == profiles.ClassSecret {
		shipped.RuleID, shipped.AllRules = 0, true
	}
	community := shipped
	community.ID, community.RuleID, community.AllRules, community.Source = "b", 942100, false, "profile:examplechat@1"
	before := config.Config{Exceptions: []config.Exception{shipped, community}}
	after := before.Clone()
	after.Mode = config.ModeBlock
	if err := profileOverlap(before, after); err != nil {
		t.Fatal(err)
	}
	if err := profileOverlap(config.Config{Exceptions: []config.Exception{shipped}}, after); err == nil {
		t.Fatal("adding the community line makes them meet")
	}
}

// Two lines meet when the engine applies both to one request and field:
// Coraza compares field names of exclusions in lower case, a final star is
// the rest of the path, an inner star one segment, an attached star a prefix.
func TestLinesMeetLikeTheEngine(t *testing.T) {
	l := func(method, path, field string) config.Exception {
		return config.Exception{Method: method, Path: path, Argument: field}
	}
	for _, c := range []struct {
		a, b config.Exception
		meet bool
	}{
		{l("POST", "/api/v4/posts", "json.message"), l("POST", "/api/v4/posts", "json.Message"), true},
		{l("POST", "/api/v4/posts", "json.*.title"), l("POST", "/api/v4/posts", "json.data.Title"), true},
		{l("POST", "/api/v4/posts", "json.*.title"), l("POST", "/api/v4/posts", "json.data.name"), false},
		{l("POST", "/hooks/*", "json.text"), l("POST", "/hooks/abc/def", "json.text"), true},
		{l("POST", "/api/*/posts", "json.text"), l("POST", "/api/v4/posts", "json.text"), true},
		{l("POST", "/api/v4/post*", "json.text"), l("POST", "/api/v4/posts", "json.text"), true},
		{l("POST", "/api/v4/post*", "json.text"), l("POST", "/api/v5/posts", "json.text"), false},
		{l("", "/api/v4/posts", "json.text"), l("PUT", "/api/v4/posts", "json.text"), true},
		{l("GET", "/api/v4/posts", "json.text"), l("POST", "/api/v4/posts", "json.text"), false},
		{l("POST", "", "json.text"), l("POST", "/anything", "json.text"), true},
		{l("POST", "/api/v4/posts", ""), l("POST", "/api/v4/posts", "json.text"), true},
	} {
		if got := linesMeet(c.a, c.b); got != c.meet {
			t.Errorf("%v meets %v = %v, want %v", c.a, c.b, got, c.meet)
		}
	}
}

// A CRS exclusion package switches off rules for the whole host in ways the
// attack test of another app's catalogue entry never sees: on a host with an
// active package, no other app may bring community lines, in either order.
func TestCRSPackageHostTakesNoCommunityLinesOfAnotherApp(t *testing.T) {
	const host = "blog.example"
	wp, ok := profiles.Get("wordpress")
	if !ok || wp.CRSPlugin == "" || crsplugins.Commit(wp.CRSPlugin) == "" {
		t.Fatal("the WordPress profile ships a CRS exclusion package")
	}
	community := func(s *Service) config.Exception {
		return config.Exception{ID: events.NewID(), RuleID: 941100, Host: host, Method: "POST", Path: "/examplechat/notes", Argument: "note", Reason: "From the test.", Source: "profile:examplechat@1", CreatedAt: s.opts.Now().UTC(), ExpiresAt: s.opts.Now().Add(30 * 24 * time.Hour).UTC()}
	}
	add := func(s *Service, ex config.Exception) error {
		_, err := s.Apply(func(c *config.Config) error { c.Exceptions = append(c.Exceptions, ex); return nil })
		return err
	}
	check := func(t *testing.T, err error) {
		t.Helper()
		var meet ProfilesMeetError
		if !errors.As(err, &meet) || !strings.Contains(err.Error(), "WordPress") || !strings.Contains(err.Error(), "examplechat") {
			t.Fatalf("a community line of another app on a WordPress host must be refused: %v", err)
		}
	}
	t.Run("community line after the package", func(t *testing.T) {
		s, _ := learningService(t, 7)
		if _, err := s.ApplyProfile(host, "wordpress", true, s.Current().Revision); err != nil {
			t.Fatal(err)
		}
		check(t, add(s, community(s)))
	})
	t.Run("the app's own catalogue line", func(t *testing.T) {
		s, _ := learningService(t, 7)
		if _, err := s.ApplyProfile(host, "wordpress", true, s.Current().Revision); err != nil {
			t.Fatal(err)
		}
		own := community(s)
		own.Source = "profile:wordpress@99"
		if err := add(s, own); err != nil {
			t.Fatalf("a WordPress catalogue line is tested with the package and may stay: %v", err)
		}
	})
	t.Run("package after a community line", func(t *testing.T) {
		s, _ := learningService(t, 7)
		if err := add(s, community(s)); err != nil {
			t.Fatal(err)
		}
		if pr, err := s.PreviewProfile(host, "wordpress"); err != nil || pr.Blocked == "" {
			t.Fatalf("the review must say why Apply is not possible: %q %v", pr.Blocked, err)
		}
		_, err := s.ApplyProfile(host, "wordpress", true, s.Current().Revision)
		check(t, err)
	})
}

// An existing meeting is exempt only as it is: another rule on the same field
// makes it a new meeting.
func TestWideningAnExistingMeetingIsRefused(t *testing.T) {
	mm, _ := profiles.Get("mattermost")
	var ml profiles.Exception
	for _, x := range mm.Exceptions {
		if x.Argument != "" && x.TargetClass != profiles.ClassSecret {
			ml = x
			break
		}
	}
	shipped := config.Exception{ID: "a", RuleID: ml.Rules[0], Host: "chat.example", Method: ml.Method, Path: ml.Path, Argument: ml.Argument, Source: "profile:mattermost@1"}
	one := shipped
	one.ID, one.RuleID, one.Source = "b", 942100, "profile:examplechat@1"
	two := one
	two.ID, two.RuleID = "c", 942110
	before := config.Config{Exceptions: []config.Exception{shipped, one}}
	after := config.Config{Exceptions: []config.Exception{shipped, one, two}}
	if err := profileOverlap(before, after); err == nil {
		t.Fatal("a second community rule on a field that already meets another app must be refused")
	}
	// Smaller stays allowed: removing a withdrawn line from an old meeting.
	if err := profileOverlap(after, before); err != nil {
		t.Fatalf("making an existing meeting smaller must be allowed: %v", err)
	}
	// Wider on the other side, or a whole field instead of one rule.
	more := shipped
	more.ID, more.RuleID = "d", ml.Rules[1]
	if err := profileOverlap(before, config.Config{Exceptions: []config.Exception{shipped, more, one}}); err == nil {
		t.Fatal("another rule of the other app on a field that already meets must be refused")
	}
	moved := one
	if ml.Path != "/api/v4/posts" {
		t.Fatalf("the test assumes the first Mattermost field line is on /api/v4/posts: %s", ml.Path)
	}
	moved.Path = "/api/v4/post*"
	if err := profileOverlap(before, config.Config{Exceptions: []config.Exception{shipped, moved}}); err == nil {
		t.Fatal("the same rules at a wider place are a new meeting and must be refused")
	}
	all := one
	all.RuleID, all.AllRules = 0, true
	if err := profileOverlap(before, config.Config{Exceptions: []config.Exception{shipped, all}}); err == nil {
		t.Fatal("turning a met community line into an all-rules line must be refused")
	}
}
