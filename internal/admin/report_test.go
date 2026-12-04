package admin

import (
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/history"
	"zoraxy-waf-plugin/internal/service"
	"zoraxy-waf-plugin/internal/tally"
)

func TestReportPeriods(t *testing.T) {
	loc, _ := time.LoadLocation("Europe/Berlin")
	now := time.Date(2026, 11, 4, 20, 0, 0, 0, loc) // a Wednesday
	from, to, prev, ok := reportPeriod("weekly", now, loc)
	if !from.Equal(time.Date(2026, 10, 26, 0, 0, 0, 0, loc)) || !to.Equal(time.Date(2026, 11, 2, 0, 0, 0, 0, loc)) || !prev.Equal(time.Date(2026, 10, 19, 0, 0, 0, 0, loc)) || !ok {
		t.Fatalf("weekly %v %v %v", from, to, prev)
	}
	from, to, _, ok = reportPeriod("monthly", now, loc)
	if !from.Equal(time.Date(2026, 10, 1, 0, 0, 0, 0, loc)) || !to.Equal(time.Date(2026, 11, 1, 0, 0, 0, 0, loc)) || ok {
		t.Fatalf("monthly %v %v", from, to)
	}
	// Due on Monday from 07:00 for one day, once per period.
	mon := time.Date(2026, 11, 9, 7, 0, 0, 0, loc)
	if _, due := reportDue("weekly", mon.Add(-time.Minute), loc, time.Time{}); due {
		t.Fatal("due before 07:00")
	}
	start, due := reportDue("weekly", mon.Add(time.Minute), loc, time.Time{})
	if !due || !start.Equal(time.Date(2026, 11, 2, 0, 0, 0, 0, loc)) {
		t.Fatal("not due on Monday 07:01", start)
	}
	if _, due := reportDue("weekly", mon.Add(time.Hour), loc, start); due {
		t.Fatal("sent twice")
	}
	if _, due := reportDue("weekly", mon.Add(25*time.Hour), loc, time.Time{}); due {
		t.Fatal("a report older than a day must not be sent late")
	}
	if _, due := reportDue("monthly", time.Date(2026, 12, 1, 7, 30, 0, 0, loc), loc, time.Time{}); !due {
		t.Fatal("monthly not due on the 1st")
	}
}

func TestReportHasNoRequestValuesAndShortensIPs(t *testing.T) {
	s, h := setup(t)
	now := time.Now()
	ev := events.Event{ID: "a", Time: now, Host: "shop.example", ClientIP: "203.0.113.7", Method: "GET", Path: "/search", Query: "q=SECRET-VALUE", Action: events.ActionWouldBlock}
	s.Events().Add(ev)
	s.History().Record(events.ActionWouldBlock)
	s.Tally().Add(tally.Attack{Time: now, IP: "203.0.113.7", Country: "AE", Host: "shop.example", Category: "SQL injection", RuleID: "942100", RuleText: "SQL Injection Attack"})
	r := buildReport(s, "7d", now, time.Local)
	md := r.markdown()
	for _, want := range []string{"Last 7 days", "| Attacks | 1 |", "SQL injection **1** (1 IP)", "- `203.0.113.7` (AE) **1** · `shop.example` · SQL injection", "shop.example"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown lacks %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "SECRET-VALUE") {
		t.Fatal("request values must never reach a report")
	}
	if strings.Contains(md, "Change") {
		t.Fatalf("no comparison before the counters started:\n%s", md)
	}
	c := s.Current()
	c.Alerts.Report.ShortIPs = true
	if _, err := s.Apply(func(x *config.Config) error { x.Alerts = c.Alerts; return nil }); err != nil {
		t.Fatal(err)
	}
	if md := buildReport(s, "7d", now, time.Local).markdown(); !strings.Contains(md, "`203.0.113.0/24` (AE)") || strings.Contains(md, "203.0.113.7") {
		t.Fatalf("short IPs:\n%s", md)
	}
	w := call(h, "GET", "/ui/report?period=30d", "", "token", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Last 30 days") || !strings.Contains(w.Body.String(), "report.css") || strings.Contains(w.Body.String(), "SECRET-VALUE") {
		t.Fatal(w.Code, w.Body.String()[:300])
	}
	if w := call(h, "POST", "/ui/api/report/send", `{"period":"7d"}`, "token", "token"); w.Code != 502 {
		t.Fatal("sending without a receiver must fail visibly", w.Code)
	}
}

func TestShortIP(t *testing.T) {
	for in, want := range map[string]string{"203.0.113.7": "203.0.113.0/24", "2001:db8:1:2::5": "2001:db8:1::/48", "bad": "bad"} {
		if got := shortIP(in); got != want {
			t.Fatalf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestDelta(t *testing.T) {
	for _, c := range []struct {
		cur, prev uint64
		want      string
	}{{0, 0, "no change"}, {5, 5, "no change"}, {5, 0, "new"}, {6, 4, "+50 %"}, {2, 4, "-50 %"}} {
		if got := delta(c.cur, c.prev); got != c.want {
			t.Errorf("delta(%d, %d) = %q, want %q", c.cur, c.prev, got, c.want)
		}
	}
}

// A report from known attacks at a fixed time, compared character by character.
func TestReportMarkdownIsExact(t *testing.T) {
	loc, _ := time.LoadLocation("Europe/Berlin")
	at := func(s string) time.Time { v, _ := time.ParseInLocation("2006-01-02 15:04", s, loc); return v }
	ts := tally.New(t.TempDir(), loc)
	for i := 0; i < 3; i++ {
		ts.Add(tally.Attack{Time: at("2026-11-03 10:00"), IP: "198.51.100.7", Country: "NL", Host: "shop.example", Category: "SQL injection", RuleID: "942100", RuleText: "SQL Injection Attack"})
	}
	ts.Add(tally.Attack{Time: at("2026-11-04 08:30"), IP: "203.0.113.9", Host: "blog.example", Category: "File inclusion (LFI)", RuleID: "930120", RuleText: "OS File Access Attempt"})
	from, to := at("2026-10-26 00:00"), at("2026-11-09 00:00")
	r := report{Title: "Weekly report, 2 Nov – 8 Nov 2026", From: from, To: to, Status: "3 of 3 hosts block. No inspection gaps: no engine errors, no overload, every body inspected.",
		Todo:    []ProtectionItem{{Label: "1 exception expires within 7 days"}},
		Counts:  history.Counts{Blocked: 4, Allowed: 96},
		Prev:    &history.Counts{Blocked: 2, Allowed: 50},
		Ranking: ts.Period(from, to, 5),
		Changes: []string{"3 Nov 09:00 · Mattermost v3 applied to chat.example"}}
	want := `**Weekly report, 2 Nov – 8 Nov 2026**
3 of 3 hosts block. No inspection gaps: no engine errors, no overload, every body inspected.

**To do now**
- 1 exception expires within 7 days

| | This period | Change |
|---|---:|---:|
| Attacks | 4 | +100 % |
| Blocked | 4 | +100 % |
| Not blocked (learning, report only) | 0 | no change |
| Not fully inspected | 0 | no change |
| Requests recorded | 100 | +92 % |

**Attack types:** SQL injection **3** (1 IP) · File inclusion (LFI) **1** (1 IP)
**Top targets:** §shop.example§ **3** (1 IP) · §blog.example§ **1** (1 IP)
**Top rules:** 942100 SQL Injection Attack **3** · 930120 OS File Access Attempt **1**
**Top sources**
- §198.51.100.7§ (NL) **3** · §shop.example§ · SQL injection
- §203.0.113.9§ **1** · §blog.example§ · File inclusion (LFI)
**Top countries:** NL **3** (1 IP)

**Changes to the protection**
- 3 Nov 09:00 · Mattermost v3 applied to chat.example
`
	want = strings.ReplaceAll(want, "§", "`") // values from requests are inline code
	if got := r.markdown(); got != want {
		t.Fatalf("markdown differs:\n--- got\n%s\n--- want\n%s", got, want)
	}
}

// Reports describe changes in words; internal field paths say nothing to a reader.
func TestChangeTextIsReadable(t *testing.T) {
	e := config.PublicHistoryEntry{Revision: 4, Changes: []config.Change{
		{Field: "hosts.app.example.mode", From: `"learn"`, To: `"block"`},
		{Field: "gc_target", From: "100", To: "50"},
		{Field: "revision", From: "3", To: "4"},
		{Field: "exceptions[2]", To: "{}"},
		{Field: "exceptions[3]", To: "{}"},
		{Field: "invert_failure_hosts", To: "[]"},
		{Field: "hosts.app.example.methods", To: `["PUT"]`},
	}}
	if got := describeChange(config.Change{Field: "max_body_kb", To: "96"}); got != "body inspection limit: 96 KiB" {
		t.Fatalf("%q", got)
	}
	if got := describeChange(config.Change{Field: "hosts.app.example.body_timeout_ms", To: "1500"}); got != "app.example: inspection timeout: 1500 ms" {
		t.Fatalf("%q", got)
	}
	if got := describeChange(config.Change{Field: "hosts.new.example", To: `{"mode":"learn"}`}); got != "new.example: own settings" {
		t.Fatalf("%q", got)
	}
	got := changeText(e)
	if got != "app.example: block; speed level: 50; exceptions; 2 more" {
		t.Fatalf("%q", got)
	}
	for _, bad := range []string{"gc_target", "hosts.", "revision 4"} {
		if strings.Contains(got, bad) {
			t.Fatalf("internal name %q in %q", bad, got)
		}
	}
}

// A report claims only what it counted: no requests, no assurance.
func TestReportStatusClaimsOnlyWhatWasCounted(t *testing.T) {
	sum := Summary{Health: service.Health{Engine: engine.Health{OK: true}}, Learning: service.LearningSummary{Hosts: 2, Blocking: 2}}
	if got := reportStatus(sum, history.Counts{}, time.Local); got != "Now: 2 of 2 hosts block. In this period: no inspected requests recorded." {
		t.Fatalf("%q", got)
	}
	none := Summary{Health: service.Health{Engine: engine.Health{OK: true}}}
	if got := reportStatus(none, history.Counts{}, time.Local); !strings.HasPrefix(got, "Now: no host is inspected") {
		t.Fatalf("no host: %q", got)
	}
	// A request that passed partly inspected in learning is a finding (would block) and counts as not fully inspected.
	if got := reportStatus(sum, history.Counts{Allowed: 10, WouldBlock: 1, Partial: 1}, time.Local); !strings.HasSuffix(got, "In this period: 1 requests were not fully inspected (engine errors, overload, or passed with fields or a body behind a limit).") {
		t.Fatalf("partial in learning: %q", got)
	}
	if got := reportStatus(sum, history.Counts{Allowed: 10}, time.Local); !strings.HasSuffix(got, "Among recorded requests in this period: no engine errors or overload, and none reached its service partly inspected.") {
		t.Fatalf("%q", got)
	}
}

// Shortened IPs of one network are one line, with the counts added up.
func TestShortIPsOfOneNetworkMerge(t *testing.T) {
	t0 := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)
	rows := mergeShortIPs([]tally.IPRow{
		{IP: "198.51.100.7", Count: 3, Country: "NL", Hosts: []string{"a.example"}, Categories: []string{"SQL injection"}, First: t0, Last: t0},
		{IP: "203.0.113.9", Count: 4, Hosts: []string{"b.example"}, First: t0, Last: t0},
		{IP: "198.51.100.200", Count: 2, Over: 1, Country: "NL", Hosts: []string{"c.example", "a.example"}, Categories: []string{"XSS"}, First: t0.Add(-time.Hour), Last: t0.Add(time.Hour)},
	})
	if len(rows) != 2 || rows[0].IP != "198.51.100.0/24" || rows[0].Count != 5 || rows[0].Over != 1 || rows[0].Country != "NL" ||
		len(rows[0].Hosts) != 2 || len(rows[0].Categories) != 2 || !rows[0].First.Equal(t0.Add(-time.Hour)) || !rows[0].Last.Equal(t0.Add(time.Hour)) {
		t.Fatalf("merged: %+v", rows)
	}
}

// An engine without rule names (CrowdSec) gets no rule line, not "+ N from other rules".
func TestReportMarkdownWithoutRules(t *testing.T) {
	loc := time.UTC
	ts := tally.New(t.TempDir(), loc)
	at := time.Date(2026, 11, 3, 10, 0, 0, 0, loc)
	ts.Add(tally.Attack{Time: at, IP: "198.51.100.7", Host: "shop.example", Category: "CrowdSec"})
	r := report{Title: "t", From: at.Add(-time.Hour), To: at.Add(time.Hour), Counts: history.Counts{Blocked: 1}, Ranking: ts.Period(at.Add(-time.Hour), at.Add(time.Hour), 5)}
	if md := r.markdown(); strings.Contains(md, "Top rules") || strings.Contains(md, "from other rules") {
		t.Fatalf("rule line without rules:\n%s", md)
	}
}

// Notes are not to-dos; hints reach the chat report too.
func TestReportSeparatesNotesAndKeepsHints(t *testing.T) {
	r := report{Title: "t", Todo: []ProtectionItem{{Label: "1 of 2 hosts block", Hint: "1 report only"}}, Notes: []ProtectionItem{{Label: "Starts blocking within 7 days: a.example 9 Nov 10:00", Info: true}}}
	md := r.markdown()
	if !strings.Contains(md, "**To do now**\n- 1 of 2 hosts block · 1 report only\n") || !strings.Contains(md, "**Notes**\n- Starts blocking") {
		t.Fatalf("%s", md)
	}
}
