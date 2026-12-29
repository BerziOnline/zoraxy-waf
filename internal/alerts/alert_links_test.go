package alerts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// An inspection-limit notice (a chat app's performance report over the field
// limit) as the admin needs it: which host and request, why, what was answered,
// what the request was, when in local time, and a link straight to it.
const (
	alertBase = "http://edge-1.example:8000/plugin.ui/io.github.example.waf/ui/"
	mmDesktop = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Electron/40.0.0 Safari/537.36 Mattermost/5.12.0"
	eventID   = "0cbe5f0a1b2c3d4e5f60718293a4b5c6"
)

func berlin(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip("no time zone data:", err)
	}
	return loc
}

// textFixture: one Mattermost-style receiver with a mention, the usual chat
// setup; returns the posted chat texts.
func textFixture(t *testing.T) (*Notifier, *time.Time, *[]string) {
	t.Helper()
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			t.Error(err)
		}
		got = append(got, m["text"])
	}))
	t.Cleanup(srv.Close)
	n := New("Zoraxy WAF", nil)
	s := Defaults()
	s.Enabled, s.EngineHealth, s.BurstCount, s.ExceptionExpiryDays = true, false, 0, 0
	s.Sinks = []Sink{{ID: "mm", Format: "text", URL: srv.URL, Mention: "@admin"}}
	n.Apply(s)
	now := time.Date(2026, 1, 15, 9, 0, 0, 0, time.UTC)
	n.now = func() time.Time { return now }
	n.SetInstance("edge-1")
	n.SetLinkBase(alertBase)
	n.loc = berlin(t)
	return n, &now, &got
}

func clientPerf() LimitEvent {
	return LimitEvent{Host: "mm.example", Method: "POST", Path: "/api/v4/client_perf", ExactPath: "/api/v4/client_perf", Reason: "body_fields", Action: "blocked",
		ClientIP: "198.51.100.60", Counted: 1800, Limit: 1000, Policy: "block_notify", ContentClass: "structured", InspectMS: 2450,
		Unusual: true, LearnedMax: 450, EventID: eventID, Status: 400, UserAgent: mmDesktop, ContentType: "application/json", BodyBytes: 97500}
}

func TestLimitNoticeShowsRequestLinkAndLocalTime(t *testing.T) {
	n, _, got := textFixture(t)
	n.RecordLimit(clientPerf())
	limitTick(n)
	if len(*got) != 1 {
		t.Fatalf("messages: %q", *got)
	}
	text := (*got)[0]
	t.Log("\n" + text)
	for _, want := range []string{
		"@admin **Zoraxy WAF (edge-1) – Inspection limit blocked a request** (warning)",
		"Host `mm.example` · Request `POST /api/v4/client_perf`",
		"1800 body fields, limit 1000; blocked; nothing reached the app.",
		"Unusual field count: usually up to 450 on this path.",
		"Answered HTTP 400.",
		"Request: `application/json`, 95.2 KiB · inspected for 2.45 s · from client IP `198.51.100.60` · `Mattermost Desktop 5.12.0 (Windows)`",
		"When: 2026-01-15 10:00:00 CET",
		"[Open this request in the WAF](" + alertBase + "#open-event=" + eventID + ") · event `" + eventID[:8] + "`",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	for _, unwanted := range []string{"2026-01-15T09:00:00Z", " to 2026", "Reasons:", "WAF → Events → this request"} {
		if strings.Contains(text, unwanted) {
			t.Errorf("unexpected %q in\n%s", unwanted, text)
		}
	}
}

// Advice that cannot apply stays out: an app cannot be asked to split its
// requests, and the 64-KiB sentence belongs to cut bodies only. A program
// (own automation) keeps the split advice; a cut body keeps the byte note.
func TestLimitNoticeAdviceFitsTheSender(t *testing.T) {
	notice := func(r LimitRow) string {
		budget := "Some deliveries here have more fields than this machine should check per request (2200 fields ≈ 1.9 s; safe budget 1000 fields). Ask the sender to split them into parts of at most 1000 fields."
		if !BrowserApp(r.UserAgent) {
			return budget
		}
		return ""
	}
	n, _, got := textFixture(t)
	n.fieldBudgetNotice = nil
	n.PrepareFieldBudgetNotice = func() func(LimitRow) string { return notice }
	n.RecordLimit(clientPerf())
	e := clientPerf()
	e.Path, e.ExactPath, e.UserAgent, e.EventID = "/hooks/abc", "/hooks/abc", "curl/8.5.0", "1cbe5f0a1b2c3d4e5f60718293a4b5c6"
	n.RecordLimit(e)
	limitTick(n)
	text := strings.Join(*got, "\n")
	if strings.Count(text, "Ask the sender to split") != 1 || !strings.Contains(text, "`curl/8.5.0`") {
		t.Fatalf("split advice must follow the sender:\n%s", text)
	}
}

func TestLimitSummaryLinksToTheFilteredList(t *testing.T) {
	n, now, got := textFixture(t)
	for i := 0; i < 5; i++ {
		e := clientPerf()
		e.Path = "/api/v4/uploads/" + strings.Repeat("a", 26)
		e.ClientIP = []string{"192.0.2.1", "192.0.2.2", "192.0.2.1", "192.0.2.3", "192.0.2.4"}[i]
		n.RecordLimit(e)
		*now = now.Add(time.Minute)
	}
	limitTick(n)
	*now = now.Add(15 * time.Minute)
	limitTick(n)
	if len(*got) != 2 {
		t.Fatalf("messages: %q", *got)
	}
	summary := (*got)[1]
	t.Log("\n" + summary)
	for _, want := range []string{
		"Host `mm.example` · Request `POST /api/v4/uploads/{id}` · 4 requests",
		"from 4 client IPs:",
		"When: 2026-01-15 10:01:00 to 10:04:00 CET",
		"[Open these requests in the WAF](" + alertBase + "#open-events?",
		"host=mm.example", "method=POST", "path=%2Fapi%2Fv4%2Fuploads%2F%7Bid%7D", "limit_kind=fields", "since=2026-01-15T09%3A00%3A58Z", "action=blocked",
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("missing %q in\n%s", want, summary)
		}
	}
}

// Without a known page address the notice simply has no link.
func TestAlertWithoutLinkBaseHasNoLink(t *testing.T) {
	n, _, got := textFixture(t)
	n.SetLinkBase("")
	n.RecordLimit(clientPerf())
	limitTick(n)
	if len(*got) != 1 || strings.Contains((*got)[0], "](") || strings.Contains((*got)[0], "Open ") {
		t.Fatalf("unexpected link: %q", *got)
	}
	// Without a page address the event ID still names the request.
	if !strings.Contains((*got)[0], "In the WAF: event `"+eventID[:8]+"`") {
		t.Fatalf("no event ID: %q", (*got)[0])
	}
}

// JSON receivers get the same facts as fields, and the link.
func TestJSONAlertCarriesInstanceLinkAndRequestFacts(t *testing.T) {
	n, _, got := limitFixture(t)
	n.SetInstance("edge-1")
	n.SetLinkBase(alertBase)
	n.RecordLimit(clientPerf())
	limitTick(n)
	if len(*got) != 1 {
		t.Fatalf("alerts: %+v", *got)
	}
	a := (*got)[0]
	r := a.LimitReport.Rows[0]
	if a.Instance != "edge-1" || a.Link != alertBase+"#open-event="+eventID || r.EventID != eventID || r.Status != 400 ||
		r.UserAgent != mmDesktop || r.ContentType != "application/json" || r.BodyBytes != 97500 || r.App != "Mattermost Desktop 5.12.0 (Windows)" {
		t.Fatalf("alert facts: %+v row %+v", a, r)
	}
}

// Every other alert links to the page as well: the test alert to the
// overview, an attack burst to its events, a false block to its requests.
func TestOtherAlertsLinkToThePage(t *testing.T) {
	n, _, got := textFixture(t)
	if err := n.Test(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || !strings.Contains((*got)[0], "**Zoraxy WAF (edge-1) – Test alert** (info)") ||
		!strings.Contains((*got)[0], "[Open the WAF]("+alertBase+"#open-tab=overview)") {
		t.Fatalf("test alert: %q", *got)
	}
	lk := n.linker()
	fb := n.withLink(falseBlockAlert(FalseBlock{Key: "k", Host: "mm.example", Method: "POST", Path: "/api/v4/posts", Rule: 930120, Count: 3}), lk.falseBlockURL(FalseBlock{Host: "mm.example", Method: "POST", Path: "/api/v4/posts", Rule: 930120}))
	if !strings.Contains(fb.Link, "#open-events?") || !strings.Contains(fb.Link, "rule_ids=930120") || !strings.Contains(fb.Link, "path=%2Fapi%2Fv4%2Fposts") {
		t.Fatalf("false block link: %q", fb.Link)
	}
}

func TestMailShowsTheLink(t *testing.T) {
	plain, htmlBody := renderMailLinks("Host `a` · Request `GET /`\n[Open this request in the WAF]("+alertBase+"#open-event="+eventID+")", strings.TrimSuffix(alertBase, ""))
	if !strings.Contains(plain, "Open this request in the WAF: "+alertBase+"#open-event="+eventID) {
		t.Fatalf("plain: %s", plain)
	}
	if !strings.Contains(htmlBody, `<a href="`+alertBase+`#open-event=`+eventID+`">Open this request in the WAF</a>`) {
		t.Fatalf("html: %s", htmlBody)
	}
	// A link inside a request value (backticks) stays text.
	_, h := renderMail("`[x](javascript:alert(1))`")
	if strings.Contains(h, "<a ") {
		t.Fatalf("request value became a link: %s", h)
	}
	// A link from request text (a false-block path is not in backticks)
	// pointing anywhere but this page stays text.
	plain, h = renderMailLinks("POST /x[click](https://evil.example/#open-event=1) blocked", alertBase)
	if strings.Contains(h, "<a ") || !strings.Contains(plain, "[click](https://evil.example/#open-event=1)") {
		t.Fatalf("foreign link: %s | %s", plain, h)
	}
}

func TestValidLinkBase(t *testing.T) {
	for in, want := range map[string]string{
		"http://proxy.home.arpa:8000/plugin.ui/x/ui/": "http://proxy.home.arpa:8000/plugin.ui/x/ui/",
		"https://waf.example/plugin.ui/x/ui":          "https://waf.example/plugin.ui/x/ui/",
		"":                                            "",
	} {
		if got, err := ValidLinkBase(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if _, err := ValidLinkBase("http://x/" + strings.Repeat("a", 503)); err == nil { // 512 bytes, 513 with the slash
		t.Error("accepted an address that is too long once normalised")
	}
	for _, bad := range []string{"ftp://x/", "javascript:alert(1)", "http://u:p@x/", "http://x/?a=1", "http://x/#a", "http://x/a b", "http://x/a)", "//x/", "http:///x"} {
		if _, err := ValidLinkBase(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAppLabel(t *testing.T) {
	for ua, want := range map[string]string{
		mmDesktop: "Mattermost Desktop 5.12.0 (Windows)",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Electron/38.2.0 Safari/537.36 Mattermost/5.11.3": "Mattermost Desktop 5.11.3 (Linux)",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36":                         "Chrome 131 (Windows)",
		"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0":                                                                  "Firefox 133 (Linux)",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1": "Safari 18 (iOS)",
		"curl/8.5.0":                "curl/8.5.0",
		"Go-http-client/1.1":        "Go-http-client/1.1",
		"Mattermost/2.23.0 Android": "Mattermost/2.23.0 (Android)",
		"":                          "",
	} {
		if got := appLabel(ua); got != want {
			t.Errorf("%q: got %q want %q", ua, got, want)
		}
	}
}

// Header values in the journal read back as written: invalid bytes would
// grow into U+FFFD on save and fail the length check when loading.
func TestBoundedTextSurvivesTheJournal(t *testing.T) {
	for _, in := range []string{strings.Repeat("é", 300), strings.Repeat("\xff", 600), "Mozilla/5.0 \xc3"} {
		out := boundedText(in, 512)
		b, _ := json.Marshal(out)
		var back string
		if err := json.Unmarshal(b, &back); err != nil || back != out || len(back) > 512 || !utf8.ValidString(out) {
			t.Errorf("%q -> %q (%d bytes, back %d)", in[:8], out[:8], len(out), len(back))
		}
	}
}

// The link is its own line, not part of the last list entry.
func TestLinkAfterAList(t *testing.T) {
	for msg, want := range map[string]string{"Report\n- a\n- b\n": "- b\n\n[Open the WAF]", "- a\ntext": "- a\ntext\n[Open the WAF]", "": "\n[Open the WAF]"} {
		if got := (Alert{Message: msg, Link: alertBase + "#open-tab=overview"}).withLinkLine(); !strings.Contains(got, want) {
			t.Errorf("%q: %q", msg, got)
		}
	}
}
