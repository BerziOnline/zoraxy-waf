package admin

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/history"
)

// The dashboard warns in the configured time before an expiry and says what
// an expired exception does now.
func TestOverviewNamesExpiringAndExpiredExceptions(t *testing.T) {
	s, _ := setup(t)
	now := s.Now()
	ex := func(id string, left time.Duration) config.Exception {
		return config.Exception{ID: id, RuleID: 942100, Host: "shop.example", Path: "/" + id, Reason: "test", CreatedAt: now.Add(-400 * 24 * time.Hour), ExpiresAt: now.Add(left)}
	}
	item := func() ProtectionItem {
		for _, it := range summarize(s, now, time.Local, "").Protection.Items {
			if it.ID == "exceptions" {
				return it
			}
		}
		t.Fatal("no exceptions item")
		return ProtectionItem{}
	}
	set := func(change func(c *config.Config)) {
		t.Helper()
		if _, err := s.Apply(func(c *config.Config) error { change(c); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	never := ex("never", 0)
	never.NoExpiry, never.ExpiresAt = true, time.Time{}
	set(func(c *config.Config) {
		c.ExpiredExceptions = config.ExpiredKeep
		c.Exceptions = []config.Exception{ex("far", 30*24*time.Hour), never}
	})
	if it := item(); !it.OK || it.Label != "No exception expires within 14 days · 1 never expires" {
		t.Fatalf("nothing due: %+v", it)
	}
	// 10 days left: inside the 14-day default, outside a 7-day setting.
	set(func(c *config.Config) { c.Exceptions = append(c.Exceptions, ex("soon", 10*24*time.Hour)) })
	if it := item(); it.OK || it.Label != "1 exception expires within 14 days" || !strings.Contains(it.Hint, "keep applying afterwards") || it.Tab != "exceptions" {
		t.Fatalf("10 days left with 14 days warning: %+v", it)
	}
	set(func(c *config.Config) { c.Alerts.ExceptionExpiryDays = 7 })
	if it := item(); !it.OK || !strings.HasPrefix(it.Label, "No exception expires within 7 days") {
		t.Fatalf("10 days left with 7 days warning: %+v", it)
	}
	set(func(c *config.Config) { c.Alerts.ExceptionExpiryDays = 0 }) // alert off: the dashboard still warns
	if it := item(); it.OK || it.Label != "1 exception expires within 14 days" {
		t.Fatalf("alert off: %+v", it)
	}
	set(func(c *config.Config) { c.Exceptions = append(c.Exceptions, ex("gone", -time.Hour)) })
	sum := summarize(s, now, time.Local, "")
	if it := item(); it.OK || it.Label != "1 expired exception still applies, 1 expires within 14 days" || !strings.Contains(it.Hint, "let them never expire") {
		t.Fatalf("expired, kept: %+v", it)
	}
	if e := sum.Exceptions; e.Expired != 1 || e.ExpiringSoon != 1 || e.Never != 1 || e.Active != 3 || !e.ExpiredApply || e.WarnDays != 14 {
		t.Fatalf("counts %+v", e)
	}
	set(func(c *config.Config) { c.ExpiredExceptions = config.ExpiredDisable })
	if it := item(); it.OK || it.Label != "1 expired exception, 1 expires within 14 days" || !strings.Contains(it.Hint, "the rules apply again") {
		t.Fatalf("expired, disabled: %+v", it)
	}
}

// The mail password is never returned, survives a save that shows it as
// "stored", and does not follow a changed server. A page from before the
// setting for expired exceptions keeps that setting.
func TestMailPasswordAndExpirySettingThroughTheAPI(t *testing.T) {
	s, h := setup(t)
	c := s.Current()
	c.ExpiredExceptions = config.ExpiredDisable
	c.Alerts.SMTP = alerts.SMTP{Host: "smtp.example.com", Port: 587, Security: "starttls", Username: "waf", Password: "s3cret-pass", From: "waf@example.com"}
	c.Alerts.Sinks = []alerts.Sink{{ID: "m", Name: "ops", Format: "email", To: "ops@example.com"}}
	put := func(c config.Config, drop ...string) string {
		t.Helper()
		b, _ := json.Marshal(c)
		if len(drop) > 0 {
			var m map[string]json.RawMessage
			_ = json.Unmarshal(b, &m)
			for _, k := range drop {
				delete(m, k)
			}
			b, _ = json.Marshal(m)
		}
		w := call(h, "PUT", "/ui/api/config", string(b), "token", "token")
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		return w.Body.String()
	}
	if body := put(c); strings.Contains(body, "s3cret-pass") || !strings.Contains(body, `"password":"stored"`) {
		t.Fatalf("the saved configuration must not return the mail password: %s", body)
	}
	if w := call(h, "GET", "/ui/api/state", "", "token", ""); strings.Contains(w.Body.String(), "s3cret-pass") {
		t.Fatal("state returns the mail password")
	}
	if w := call(h, "GET", "/ui/api/changes", "", "token", ""); strings.Contains(w.Body.String(), "s3cret-pass") {
		t.Fatalf("the change history returns the mail password: %s", w.Body)
	}
	// What the page sends back: "stored", and (an old page) no expiry setting.
	c = s.Current()
	c.Alerts.SMTP.Password = "stored"
	put(c, "expired_exceptions")
	if got := s.Current(); got.Alerts.SMTP.Password != "s3cret-pass" || got.ExpiredExceptions != config.ExpiredDisable {
		t.Fatalf("password or expiry setting lost: %q %q", got.Alerts.SMTP.Password, got.ExpiredExceptions)
	}
	// Another port or encryption on the same server and account keeps it.
	c = s.Current()
	c.Alerts.SMTP.Password, c.Alerts.SMTP.Port, c.Alerts.SMTP.Security = "stored", 465, "tls"
	put(c)
	if got := s.Current().Alerts.SMTP; got.Password != "s3cret-pass" || got.Port != 465 {
		t.Fatalf("a changed port must keep the password: %+v", got)
	}
	// Another user name: the password is not reused for it.
	c = s.Current()
	c.Alerts.SMTP.Password, c.Alerts.SMTP.Username = "stored", "someone-else"
	put(c)
	if got := s.Current().Alerts.SMTP; got.Password != "" {
		t.Fatalf("the password followed a changed user name: %+v", got)
	}
	// Another server: the password does not go there.
	c = s.Current()
	c.Alerts.SMTP.Password, c.Alerts.SMTP.Username = "s3cret-pass", "waf"
	put(c)
	c = s.Current()
	c.Alerts.SMTP.Password, c.Alerts.SMTP.Host = "stored", "smtp.attacker.example"
	put(c)
	if got := s.Current().Alerts.SMTP; got.Password != "" || got.Host != "smtp.attacker.example" {
		t.Fatalf("the password followed a changed server: %+v", got)
	}
}

// The overview names up to four hosts that passed requests partly inspected;
// "more hosts" always stands for at least two.
func TestOverviewNamesPartlyInspectedHosts(t *testing.T) {
	s, _ := setup(t)
	item := func() string {
		for _, it := range summarize(s, s.Now(), time.Local, "").Protection.Items {
			if it.ID == "partial" {
				return it.Label
			}
		}
		return ""
	}
	for i, want := range []string{"a.example (1)", "b.example (1)", "c.example (1)", "d.example (1)"} {
		s.History().RecordPartial(want[:9], "fields")
		if got := item(); !strings.Contains(got, want) || strings.Contains(got, "more host") {
			t.Fatalf("%d hosts: every host must be named: %q", i+1, got)
		}
	}
	s.History().RecordPartial("e.example", "body")
	s.History().RecordPartial("e.example", "body")
	if got := item(); !strings.HasSuffix(got, ": e.example (2), a.example (1), b.example (1), 2 more hosts") {
		t.Fatalf("five hosts: the three with the most requests first, then \"2 more hosts\": %q", got)
	}
	// Hosts beyond the per-hour cap are summed up as "other hosts": shown last, never counted as a host.
	for i := 0; i < history.MaxPartialHosts; i++ {
		s.History().RecordPartial(fmt.Sprintf("h%02d.example", i), "fields")
	}
	got := item()
	if !strings.HasSuffix(got, " more hosts, other hosts (5)") {
		t.Fatalf("the sum for other hosts must be named last: %q", got)
	}
	for _, it := range summarize(s, s.Now(), time.Local, "").Protection.Items {
		if it.ID == "partial" && !strings.Contains(it.Hint, "\"other hosts\" sums up") {
			t.Fatalf("the hint must explain \"other hosts\": %q", it.Hint)
		}
	}
}
