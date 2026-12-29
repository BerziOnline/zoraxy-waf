package admin

import (
	"bytes"
	"fmt"
	"net/url"
	"reflect"
	"slices"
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
	s.Events().Add(events.Event{ID: "a", Time: now, Host: "shop.example", ClientIP: "203.0.113.7", Country: "AE", Method: "GET", Path: "/search", Query: "q=SECRET-VALUE", Action: events.ActionWouldBlock,
		Matches: []engine.Match{{RuleID: 942100, Message: "SQL Injection Attack", Targets: []string{"ARGS:q"}}}})
	s.History().Record(events.ActionWouldBlock)
	md := buildReport(s, "7d", now, time.Local).markdown()
	for _, want := range []string{"1 attack from outside", "1 not blocked", "- 1× `203.0.113.7` (AE) · SQL injection on `shop.example`"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown lacks %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "SECRET-VALUE") {
		t.Fatal("request values must never reach a report")
	}
	if !strings.Contains(md, "\n|---|---:|\n") {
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
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Last 30 days") || !strings.Contains(w.Body.String(), "report.css") || !strings.Contains(w.Body.String(), "</footer>") || strings.Contains(w.Body.String(), "SECRET-VALUE") || strings.Contains(w.Body.String(), "203.0.113.7") {
		t.Fatal(w.Code, w.Body.String())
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

// week is a made-up week: a survey form blocked six times until an exception
// was made, a draft still blocked, a wiki whose reader lost the connection, an
// upload, and one attack from outside.
func week(t *testing.T, at func(string) time.Time) (config.Config, []events.Event) {
	t.Helper()
	c := config.Default()
	c.Mode = config.ModeBlock
	c.Exceptions = []config.Exception{{ID: "x", RuleID: 941160, Host: "forms.example", Method: "POST", Path: "/feedback/*", Argument: "json.answers.*.text", CreatedAt: at("2026-06-06 16:00"), ExpiresAt: at("2027-06-06 16:00")}}
	html := []engine.Match{{RuleID: 941160, Targets: []string{"ARGS:json.answers.0.text"}}, {RuleID: 949110, Targets: []string{"TX:blocking_inbound_anomaly_score"}}}
	var list []events.Event
	add := func(when, host, ip, path string, ev events.Event) {
		ev.Time, ev.Host, ev.ClientIP, ev.ClientIPChecked, ev.Path = at(when), host, ip, true, path
		if ev.Action == "" {
			ev.Action, ev.Status = events.ActionBlocked, max(ev.Status, 403)
		}
		if ev.Method == "" {
			ev.Method = "POST"
		}
		list = append(list, ev)
	}
	for _, d := range []string{"2026-06-02 10:00", "2026-06-02 13:30", "2026-06-03 10:00", "2026-06-04 15:30", "2026-06-05 09:30", "2026-06-05 17:00"} {
		add(d, "forms.example", "10.0.0.5", "/feedback/summer", events.Event{Matches: html, UserAgent: "survey-form/4"})
	}
	add("2026-06-03 12:30", "forms.example", "10.0.0.5", "/feedback/summer/draft", events.Event{Matches: []engine.Match{{RuleID: 942100, Targets: []string{"ARGS:json.comment"}}}, UserAgent: "survey-form/4"})
	for range 2 {
		add("2026-06-04 20:00", "wiki.example", "198.51.100.23", "/page/save", events.Event{Status: 408, InspectionLimit: "body_wait"})
	}
	add("2026-06-06 08:30", "wiki.example", "198.51.100.40", "/page/import", events.Event{Status: 400, InspectionLimit: "fields", BodyFields: 2400, FieldLimit: 1000, Matches: []engine.Match{{RuleID: config.FieldLimitRuleBody}}})
	add("2026-06-05 14:00", "files.example", "10.0.0.8", "/albums/add", events.Event{Status: 413, InspectionLimit: "body", ContentClass: "upload", BodyLimitBytes: 65536})
	add("2026-06-07 22:00", "shop.example", "203.0.113.9", "/.env", events.Event{Method: "GET", Country: "NL", Matches: []engine.Match{{RuleID: 930130}}})
	add("2026-06-01 08:00", "photos.example", "10.0.0.8", "/photo/upload", events.Event{Action: events.ActionOversize, InspectionLimit: "body", Partial: events.PartialUpload})
	return c, list
}

// A blocked request is no attack only because it was blocked: the digest
// tells attacks from the admin's own apps and from limits.
func TestDigestSortsByWhatItMeans(t *testing.T) {
	at := func(s string) time.Time { v, _ := time.ParseInLocation("2006-01-02 15:04", s, time.UTC); return v }
	c, list := week(t, at)
	d := newDigest(list, 12, c, at("2026-06-08 07:00"), false)
	if d.Outside != (amount{Count: 1}) || d.Own != (amount{Count: 7}) || d.Limits != (amount{Count: 4}) || d.Unsorted != 0 {
		t.Fatalf("%+v", d)
	}
	names := func(l []blockCase) (out []string) {
		for _, x := range l {
			out = append(out, strings.TrimSpace(num(x.Count)+" "+x.What+" "+x.Host+" "+x.Path))
		}
		return out
	}
	for name, x := range map[string]struct{ got, want []string }{
		"ask":     {names(d.Ask), []string{"1 upload larger than 64 KiB files.example /albums/add", "1 SQL injection forms.example /feedback/summer/draft"}},
		"allowed": {names(d.Allowed), []string{"6 Cross-site scripting (XSS) forms.example /feedback/summer"}},
		"limited": {names(d.Limited), []string{"2 connection broke off while sending wiki.example /page/save", "1 more than 1,000 fields wiki.example /page/import"}},
		"seen":    {names(d.Seen), nil},
	} {
		if !slices.Equal(x.got, x.want) {
			t.Errorf("%s: %q, want %q", name, x.got, x.want)
		}
	}
	if len(d.Sources) != 1 || d.Sources[0].IP != "203.0.113.9" {
		t.Errorf("sources %+v", d.Sources)
	}
	// Without the exception the same requests would be blocked again.
	c.Exceptions = nil
	if d := newDigest(list, 13, c, at("2026-06-08 07:00"), false); len(d.Allowed) != 0 || len(d.Ask) != 3 || d.Unsorted != 1 {
		t.Errorf("without exception: %+v", d)
	}
	// Several addresses of one limit are one line without an address, also
	// when the first one comes back; a named and an unnamed request of one
	// sender are one sender.
	var pauses []events.Event
	for i, path := range []string{"/a", "/b", "/a"} {
		pauses = append(pauses, events.Event{Time: list[0].Time, Host: "wiki.example", ClientIP: "198.51.100.23", UserAgent: []string{"", "probe/1", ""}[i], Method: "POST", Path: path, Action: events.ActionBlocked, Status: 408, InspectionLimit: "body_wait"})
	}
	if l := newDigest(pauses, 3, c, at("2026-06-08 07:00"), false).Limited; len(l) != 1 || l[0].Path != "" || l[0].Method != "" || len(l[0].Clients) != 1 || l[0].Clients[0] != (blockClient{"198.51.100.23", "probe/1", 3}) {
		t.Errorf("pauses: %+v", l)
	}
	// Recorded only, later allowed: it was never blocked.
	seen := list[0]
	seen.Action = events.ActionWouldBlock
	if c, _ := week(t, at); len(newDigest([]events.Event{seen}, 1, c, at("2026-06-08 07:00"), false).Allowed) != 0 {
		t.Error("a recorded request is not a blocked one")
	}
	// A limit raised since: allowed, from outside too.
	raised, _ := week(t, at)
	raised.MaxFields = 3000
	if d := newDigest(list, 12, raised, at("2026-06-08 07:00"), false); len(d.Allowed) != 2 || len(d.Limited) != 1 {
		t.Errorf("raised limit: %+v", d)
	}
	// An address the client may have chosen is not your own network.
	forged := list[0]
	forged.ClientIPClaimed = "203.0.113.50"
	if d := newDigest([]events.Event{forged}, 1, c, at("2026-06-08 07:00"), false); d.Outside.Count != 1 || d.Own.Count != 0 {
		t.Errorf("forged own address: %+v", d)
	} else if md := (report{Now: d}).markdown(); !strings.Contains(md, "`10.0.0.5` (private address, sender not certain)") {
		t.Errorf("the reader must learn why a private address counts as outside:\n%s", md)
	}
	// An attack in a request that was also too large stays an attack.
	both := list[len(list)-2]
	both.InspectionLimit = "body"
	if d := newDigest([]events.Event{both}, 1, c, at("2026-06-08 07:00"), false); d.Outside.Count != 1 {
		t.Errorf("attack over a limit: %+v", d)
	}
	// Too large, but the address held an attack: refused for its size, still
	// an attack. A harmless protocol finding alone does not make it one.
	for rule, want := range map[int]uint64{942100: 1, 920350: 0} {
		ev := events.Event{Time: list[0].Time, Host: "shop.example", ClientIP: "203.0.113.9", Action: events.ActionBlocked, Status: 413, InspectionLimit: "body", ContentClass: "structured", Matches: []engine.Match{{RuleID: rule}}}
		if d := newDigest([]events.Event{ev}, 1, c, at("2026-06-08 07:00"), false); d.Outside.Count != want {
			t.Errorf("rule %d over the size limit: %+v", rule, d)
		}
	}
	// Allowed now needs both: no rule and no limit left that stops it.
	mixed := list[0]
	mixed.Status, mixed.InspectionLimit, mixed.ContentClass = 413, "body", "structured"
	reject, _ := week(t, at)
	reject.StructuredOversize = config.OversizeReject
	if d := newDigest([]events.Event{mixed}, 1, reject, at("2026-06-08 07:00"), false); len(d.Allowed) != 0 || len(d.Ask) != 1 {
		t.Errorf("still over the limit: %+v", d)
	}
	reject.StructuredOversize = config.OversizePrefix
	if d := newDigest([]events.Event{mixed}, 1, reject, at("2026-06-08 07:00"), false); len(d.Allowed) != 1 {
		t.Errorf("rule and limit lifted: %+v", d)
	}
	// One stored event can stand for several requests.
	many := events.Event{Time: list[0].Time, Host: "wiki.example", ClientIP: "198.51.100.23", Action: events.ActionWouldBlock, Status: 429, InspectionLimit: "client_share", NotInspected: true, CoalescedCount: 17}
	if d := newDigest([]events.Event{many}, 17, c, at("2026-06-08 07:00"), false); d.Limits != (amount{17, 17}) || d.Unsorted != 0 || !strings.HasSuffix(d.Limited[0].What, "(let through)") {
		t.Errorf("coalesced: %+v", d)
	}
}

// The weekly report from known requests, compared character by character.
func TestReportMarkdownIsExact(t *testing.T) {
	at := func(s string) time.Time { v, _ := time.ParseInLocation("2006-01-02 15:04", s, time.UTC); return v }
	c, list := week(t, at)
	now := at("2026-06-08 07:00")
	exceptions := func(host string, n int) string {
		return strings.TrimSuffix(strings.Repeat(`{"id":"1","host":"`+host+`"}, `, n), ", ")
	}
	change := func(when, note string, ch ...config.Change) config.PublicHistoryEntry {
		return config.PublicHistoryEntry{Time: at(when), Note: note, Changes: ch}
	}
	r := report{Kind: "weekly", From: at("2026-06-01 00:00"), To: at("2026-06-08 00:00"), Generated: now, Hosts: "All 4 protected hosts block attacks", Uncovered: []string{"test.example"},
		Counts: history.Counts{Blocked: 12, Allowed: 84000, Oversize: 1, Partial: 1}, Prev: &history.Counts{Blocked: 9, WouldBlock: 5, Allowed: 61000, Partial: 12},
		Now: newDigest(list, 12, c, now, false), Before: &digest{Own: amount{8, 3}, Limits: amount{6, 6}},
		Partial: partialLines([]history.HostPartial{{Host: "photos.example", Partial: history.Partial{Upload: 1}}}, history.Counts{Partial: 1}),
		Todo:    []ProtectionItem{{Label: "1 exception expires within 14 days"}},
		Changes: changeLines([]config.PublicHistoryEntry{ // newest first
			change("2026-06-06 16:00", "", config.Change{Field: "exceptions", From: exceptions("wiki.example", 4), To: exceptions("wiki.example", 4) + ", " + exceptions("forms.example", 1)}),
			change("2026-06-05 10:30", service.NoteProfile+"wiki.example", config.Change{Field: "exceptions", From: exceptions("wiki.example", 2), To: exceptions("wiki.example", 4)}, config.Change{Field: "hosts.wiki.example.profiles"}),
			change("2026-06-04 09:00", "", config.Change{Field: "alerts.report.weekly", To: "true"}),
			change("2026-06-03 08:30", service.NoteLearned+"wiki.example after 7 days: 5 requests checked", config.Change{Field: "hosts.wiki.example.mode", To: "block"}),
			change("2026-06-03 08:00", "", config.Change{Field: "exceptions", From: exceptions("wiki.example", 2), To: exceptions("wiki.example", 2)}),
			change("2026-06-02 08:00", service.NoteLearned+"photos.example after 7 days: 5 requests checked", config.Change{Field: "hosts.photos.example.mode", To: "block"}),
			change("2026-06-01 11:00", service.NoteProfile+"photos.example", config.Change{Field: "hosts.photos.example.profiles"}),
		}, time.UTC),
		name: func(ip string) string { return map[string]string{"10.0.0.5": "office-pc.example"}[ip] },
		link: func(q url.Values) string { return "https://waf.example/#open-events?" + q.Encode() }}
	want := `⚠️ **1 attack from outside, all blocked. 3 things to check.**
All 4 protected hosts block attacks. Not protected: §test.example§

**To check**
- **1× upload larger than 64 KiB** · §files.example§ · §POST /albums/add§ · from §10.0.0.8§ · last 5 Jun 14:00 · [Show](https://waf.example/#open-events?action=blocked&host=files.example&method=POST&path=%2Falbums%2Fadd&since=2026-06-01T00%3A00%3A00Z&until=2026-06-08T00%3A00%3A00Z)
- **1× SQL injection** · §forms.example§ · §POST /feedback/summer/draft§ · from §office-pc.example§ using §survey-form/4§ · last 3 Jun 12:30 · [Show](https://waf.example/#open-events?action=blocked&host=forms.example&method=POST&path=%2Ffeedback%2Fsummer%2Fdraft&since=2026-06-01T00%3A00%3A00Z&until=2026-06-08T00%3A00%3A00Z)

_From your own network and still blocked. One of your apps or a test? Then allow the request in the WAF. Unknown? Then look at that device._

- 1 exception expires within 14 days

| Requests | 1–7 Jun | 25–31 May |
|---|---:|---:|
| Attacks from outside | 1 | 0 |
| Suspicious, from your own network | 7 | 8 (3 not blocked) |
| Over a size or time limit | 4 | 6 (6 not blocked) |
| Not fully checked | 1 | 12 |
| All requests | 84,013 | 61,014 |

**Attacks from outside, by sender**
- 1× §203.0.113.9§ (NL) · File inclusion (LFI) on §shop.example§

**Blocked then, allowed now**
- **6× Cross-site scripting (XSS)** · §forms.example§ · §POST /feedback/summer§ · from §office-pc.example§ using §survey-form/4§ · last 5 Jun 17:00

**Over a limit, no attack found**
- **2× connection broke off while sending** · §wiki.example§ · §POST /page/save§ · from §198.51.100.23§ · last 4 Jun 20:00
- **1× more than 1,000 fields** · §wiki.example§ · §POST /page/import§ · from §198.51.100.40§ · last 6 Jun 08:30

_Usually a slow connection or a large, normal request. Raise a limit only if an app does not work properly._

**Not fully checked**
- 1 file upload, start of the file checked: §photos.example§ 1. Normal for large files.

**Changes to the protection**
- 2–3 Jun · Learning finished, now blocking: §photos.example§, §wiki.example§
- 1–5 Jun · App profile applied or updated: §photos.example§, §wiki.example§
- 3–6 Jun · Exceptions: 2 → 5: §forms.example§ +1, §wiki.example§ +2
- 4 Jun · Scheduled reports changed
`
	want = strings.ReplaceAll(want, "§", "`") // values from requests are inline code
	if got := r.markdown(); got != want {
		t.Fatalf("markdown differs:\n--- got\n%s\n--- want\n%s", got, want)
	}
	if strings.Contains(r.markdown(), r.Title+"\n") && r.Title != "" {
		t.Fatal("receivers print the title themselves")
	}
	var page bytes.Buffer
	if err := reportPage.Execute(&page, r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`class="verdict warn"`, "3 things to check.", "office-pc.example", "1–7 Jun", "Exceptions: 2 → 5", "Show requests"} {
		if !strings.Contains(page.String(), want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

// A quiet week is short and says so.
func TestQuietReportIsShort(t *testing.T) {
	from := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	r := report{Kind: "weekly", From: from, To: from.AddDate(0, 0, 7), Generated: from.AddDate(0, 0, 7), Hosts: "3 of 3 hosts block attacks", Counts: history.Counts{Allowed: 1200}}
	want := `✅ **No attacks from outside found. Nothing to do.**
3 of 3 hosts block attacks

| Requests | 30 Nov – 6 Dec |
|---|---:|
| Attacks from outside | 0 |
| Suspicious, from your own network | 0 |
| Over a size or time limit | 0 |
| Not fully checked | 0 |
| All requests | 1,200 |
`
	if got := r.markdown(); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// Many of everything: the message stays readable and says what it leaves out.
func TestBusyReportIsBounded(t *testing.T) {
	at := time.Date(2026, 6, 3, 3, 0, 0, 0, time.UTC)
	var list []events.Event
	for i := range 40 {
		ev := events.Event{Time: at, Host: fmt.Sprintf("h%d.example", i%9), Method: "GET", Path: fmt.Sprintf("/a%d", i), ClientIP: fmt.Sprintf("203.0.113.%d", i), ClientIPChecked: true, Action: events.ActionBlocked, Matches: []engine.Match{{RuleID: 942100}}}
		list = append(list, ev)
		ev.ClientIP = fmt.Sprintf("10.0.0.%d", i)
		list = append(list, ev)
	}
	c := config.Default()
	r := report{Kind: "weekly", From: at.AddDate(0, 0, -2), To: at.AddDate(0, 0, 5), Generated: at, Counts: history.Counts{Blocked: 500}, Now: newDigest(list, 500, c, at, false)}
	md := r.markdown()
	for _, want := range []string{"500 suspicious requests, all blocked. 420 of them are older than the event log and not sorted.", "40 things to check", "- and 35 more kinds of request", "- 35× from 35 other addresses", "| Older than the event log, not sorted | 420 |"} {
		if !strings.Contains(md, want) {
			t.Errorf("lacks %q", want)
		}
	}
	if n := strings.Count(md, "\n"); n > 40 {
		t.Errorf("%d lines", n)
	}
	if t.Failed() {
		t.Log(md)
	}
}

// Settings are described in words; internal field paths say nothing to a reader.
func TestChangeLinesAreReadable(t *testing.T) {
	day := time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)
	got := changeLines([]config.PublicHistoryEntry{{Time: day, Revision: 4, Changes: []config.Change{
		{Field: "hosts.app.example.mode", From: `"learn"`, To: `"report"`},
		{Field: "gc_target", From: "100", To: "50"},
		{Field: "revision", From: "3", To: "4"},
		{Field: "invert_failure_hosts", To: "[]"},
		{Field: "hosts.app.example.methods", To: `["PUT"]`},
		{Field: "hosts.app.example.body_timeout_ms", To: "1500"},
		{Field: "hosts.new.example", To: `{"mode":"learn"}`},
		{Field: "max_body_kb", To: "96"},
	}}, {Time: day, Note: "Learning restarted for app.example."}}, time.UTC)
	var lines []string
	for _, l := range got {
		x := l.When + " " + l.Text
		for _, h := range l.Hosts {
			x += " @" + h.Host
		}
		lines = append(lines, x)
	}
	want := []string{"3 Nov Learning restarted for app.example", "3 Nov Mode: report only @app.example", "3 Nov Speed level: 50", "3 Nov Failure handling per host changed", "3 Nov Allowed methods changed @app.example",
		"3 Nov Inspection timeout: 1500 ms @app.example", "3 Nov Own settings added @new.example", "3 Nov Body inspection limit: 96 KiB"}
	if !slices.Equal(lines, want) {
		t.Fatalf("got %q\nwant %q", lines, want)
	}
	// The note names the host, whatever else changed with it.
	got = changeLines([]config.PublicHistoryEntry{{Time: day, Note: service.NoteProfile + "a.example", Changes: []config.Change{{Field: "hosts.a.example.profiles"}, {Field: "hosts.b.example.mode", To: "block"}}}}, time.UTC)
	if len(got) != 1 || len(got[0].Hosts) != 1 || got[0].Hosts[0].Host != "a.example" {
		t.Fatalf("host of the note: %+v", got)
	}
	// One setting of many hosts is one line; every stored setting has a name.
	got = changeLines([]config.PublicHistoryEntry{{Time: day, Changes: []config.Change{
		{Field: "hosts.a.example.url_field_overflow", From: "prefix"}, {Field: "hosts.b.example.url_field_overflow", From: "prefix"},
		{Field: "url_field_overflow", From: "prefix", To: "block"}, {Field: "upload_oversize", From: "legacy", To: "reject"}, {Field: "path_budgets", From: "[]", To: "{}"}}}}, time.UTC)
	lines = nil
	for _, l := range got {
		lines = append(lines, l.Text+fmt.Sprint(len(l.Hosts)))
	}
	if want := []string{"Extra URL fields: as globally set2", "Extra URL fields: reject0", "Large uploads: reject0", "Limits for single addresses changed0"}; !slices.Equal(lines, want) {
		t.Fatalf("got %q\nwant %q", lines, want)
	}
	for i, h := 0, reflect.TypeFor[config.HostOverride](); i < h.NumField(); i++ {
		if f, _, _ := strings.Cut(h.Field(i).Tag.Get("json"), ","); fieldLabel[f] == "" {
			t.Errorf("setting %s of a host has no name in the report", f)
		}
	}
}

// A report claims only what it counted: gaps in the data, no assurance.
func TestVerdictClaimsOnlyWhatWasCounted(t *testing.T) {
	from := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	base := report{From: from, To: from.AddDate(0, 0, 7), Counts: history.Counts{Allowed: 10}}
	check := func(name, state, text string, change func(*report)) {
		t.Helper()
		r := base
		change(&r)
		if s, got := r.Verdict(); s != state || got != text {
			t.Errorf("%s: %s %q, want %s %q", name, s, got, state, text)
		}
	}
	check("quiet", "ok", "No attacks from outside found. Nothing to do.", func(r *report) {})
	check("nothing recorded", "none", "No requests recorded in this period.", func(r *report) { r.Counts = history.Counts{} })
	check("counters lost, events kept", "none", "1 attack from outside among the recorded requests, all blocked.", func(r *report) {
		r.Counts, r.CountsIncomplete, r.Now.Outside = history.Counts{}, true, amount{Count: 1}
	})
	check("late start", "none", "No attacks from outside found since 4 Nov 12:00.", func(r *report) { r.CountsIncomplete, r.CountsSince = true, from.Add(60*time.Hour) })
	check("storage error", "none", "No attacks from outside found among the recorded requests.", func(r *report) { r.CountsIncomplete = true })
	check("log rotated, all blocked", "none", "500 suspicious requests, all blocked. 420 of them are older than the event log and not sorted.", func(r *report) { r.Counts.Blocked, r.Now.Unsorted = 500, 420 })
	check("log rotated, some passed", "warn", "500 suspicious requests, 100 not blocked. 420 of them are older than the event log and not sorted.", func(r *report) { r.Counts.Blocked, r.Counts.WouldBlock, r.Now.Unsorted = 400, 100, 420 })
	check("not blocked", "warn", "3 attacks from outside, 2 not blocked (host was learning or report only).", func(r *report) { r.Now.Outside = amount{3, 2} })
	check("engine", "fault", "Engine problem: no rules. No attacks from outside found.", func(r *report) { r.Fault = "Engine problem: no rules" })
	if got := hostLine(service.LearningSummary{}, from, time.UTC); !strings.HasPrefix(got, "No host is inspected") {
		t.Error(got)
	}
	if got := hostLine(service.LearningSummary{Hosts: 4, Blocking: 2, Learning: 1, Off: 1, NextHost: "a.example", NextAt: from.Add(time.Hour)}, from, time.UTC); got != "2 of 4 protected hosts block attacks, 1 still learning (a.example blocks from 2 Nov 01:00), 1 switched off" {
		t.Error(got)
	}
}

// Request text in a to-do is code, and a hint after a list is its own line:
// without the blank line Markdown makes it part of the last entry.
func TestReportMarkdownIsSafeAndSeparated(t *testing.T) {
	r := report{Todo: []ProtectionItem{{ID: "field-budget", Label: "shop.example · POST /a_b_[x](https://evil.example)", Hint: "2,400 fields"}},
		Now: digest{Limited: []blockCase{{Host: "wiki.example", What: "connection broke off while sending", Count: 1, Clients: []blockClient{{IP: "192.0.2.9"}}}}}}
	md := r.markdown()
	if !strings.Contains(md, "- `shop.example · POST /a_b_[x](https://evil.example)` · 2,400 fields\n") || !strings.Contains(md, "\n\n_Usually a slow connection") {
		t.Fatalf("%s", md)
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

// Notes are not to-dos; hints reach the chat report too.
func TestReportSeparatesNotesAndKeepsHints(t *testing.T) {
	r := report{Todo: []ProtectionItem{{Label: "1 of 2 hosts block", Hint: "1 report only"}}, Notes: []ProtectionItem{{Label: "Starts blocking within 7 days: a.example 9 Nov 10:00", Info: true}}}
	md := r.markdown()
	if !strings.Contains(md, "**To check**\n- 1 of 2 hosts block · 1 report only\n") || !strings.Contains(md, "**Good to know**\n- Starts blocking") {
		t.Fatalf("%s", md)
	}
}
