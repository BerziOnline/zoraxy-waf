package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

const jsonSQLi = `1 UNION SELECT username,password FROM users`

func nestedJSON(open, close string, n int) string {
	return `{"x":` + strings.Repeat(open, n) + "0" + strings.Repeat(close, n) + `,"q":"` + jsonSQLi + `"}`
}

// JSON that cannot be checked to the end is the request's doing, not a failure
// of the WAF: a blocking host refuses it whatever it does when inspection fails.
func TestUncheckableJSONIsRefusedWhateverTheFailurePolicy(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	for name, c := range map[string]struct{ body, limit, reason string }{
		"objects": {nestedJSON(`{"a":`, "}", 1100), "json_depth", "waf-json-depth"},
		"lists":   {nestedJSON("[", "]", 900), "json_memory", "waf-json-memory"},
		"spaces":  {nestedJSON("[", "]", 700) + strings.Repeat(" ", 60<<10), "json_memory", "waf-json-memory"},
	} {
		for _, closed := range []bool{false, true} {
			for _, overflow := range []string{config.FieldOverflowBlock, config.FieldOverflowPrefix} {
				setMode(t, s, config.ModeBlock, func(c *config.Config) { c.FailClosed, c.FieldOverflow = closed, overflow })
				code, h := callSniff(t, s, payload("POST", "/api", c.body, withCType("application/json")))
				if code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "400" || h.Get("X-Zoraxy-Deny-Reason") != c.reason {
					t.Fatalf("%s, fail closed %t, %s: %d %v", name, closed, overflow, code, h)
				}
				ev := s.Events().List(events.Filter{Limit: 1})[0]
				if ev.Action != events.ActionBlocked || ev.Status != 400 || ev.InspectionLimit != c.limit || ev.LimitAction != "blocked" || ev.Coverage != "partial" || ev.Error != "" {
					t.Fatalf("%s: event %+v", name, ev)
				}
				// An attack at its start is named as one.
				code, h = callSniff(t, s, payload("POST", "/api", `{"a":"`+jsonSQLi+`",`+c.body[1:], withCType("application/json")))
				if code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "403" || !strings.HasPrefix(h.Get("X-Zoraxy-Deny-Reason"), "waf-942") {
					t.Fatalf("%s: attack at the start: %d %v", name, code, h)
				}
				// No rule of ours stands for it: an exception could not let it pass.
				if !ev.LimitOnly() || ev.Meaning() != events.MeansLimit || len(events.DetectionParts(ev)) != 0 || ev.Category() != "JSON too complex" {
					t.Fatalf("%s: must count as a limit without anything to allow: %+v", name, ev.Matches)
				}
			}
		}
	}
}

// The same body cut by the size limit, at an address where large requests may
// pass with only their start checked.
func TestUncheckableStartOfALargeBodyIsRefused(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.FailClosed, c.StructuredOversize = false, config.OversizePrefix })
	body := strings.TrimSuffix(nestedJSON("[", "]", 700), "}") + `,"t":"` + strings.Repeat("text ", 30<<10) + `"}`
	if code, h := callSniff(t, s, payload("POST", "/api", body, withCType("application/json"))); code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Reason") != "waf-json-memory" {
		t.Fatalf("%d %v", code, h)
	}
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.StructuredOversize = config.OversizeReject })
	if code, h := callSniff(t, s, payload("POST", "/api", body, withCType("application/json"))); code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "413" {
		t.Fatalf("the size limit comes first: %d %v", code, h)
	}
	if ev := s.Events().List(events.Filter{Limit: 1})[0]; ev.InspectionLimit != "body" || ev.Coverage != "partial" || ev.Error != "" || !ev.LimitOnly() || len(events.DetectionParts(ev)) != 0 {
		t.Fatalf("too large, nothing to allow: %+v", ev)
	}
}

func TestHarmlessChartPassesCheckedAndAttackBehindItIsBlocked(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	chart := func(q string) string {
		return `{"dashboard":{"panels":[{"series":[{"values":[0` + strings.Repeat(",0", 99) + `]}]}]},"q":"` + q + `"}`
	}
	for _, closed := range []bool{false, true} {
		setMode(t, s, config.ModeBlock, func(c *config.Config) { c.FailClosed = closed })
		before := len(s.Events().List(events.Filter{}))
		if code, h := callSniff(t, s, payload("POST", "/api", chart("hello"), withCType("application/json"))); code != wire.SniffSkip {
			t.Fatalf("harmless chart refused: %d %v", code, h)
		}
		if n := len(s.Events().List(events.Filter{})); n != before {
			t.Fatal("a completely checked request needs no event")
		}
		if code, h := callSniff(t, s, payload("POST", "/api", chart(jsonSQLi), withCType("application/json"))); code != wire.SniffDeny || !strings.HasPrefix(h.Get("X-Zoraxy-Deny-Reason"), "waf-942") {
			t.Fatalf("attack behind a chart: %d %v", code, h)
		}
	}
}

// Learning and report hosts block nothing. The event says what would happen,
// and there is no finding to decide: no exception covers such a request.
func TestUncheckableJSONWhileLearning(t *testing.T) {
	s, _ := learningService(t, 7)
	p := payload("POST", "/api", nestedJSON("[", "]", 900), withCType("application/json"), withHost("app.example", ""))
	p.Header["Authorization"] = []string{"Bearer x"}
	if code, h := callSniff(t, s, p); code != wire.SniffSkip {
		t.Fatalf("learning blocked: %d %v", code, h)
	}
	ev := s.Events().List(events.Filter{Limit: 1})[0]
	if ev.Action != events.ActionWouldBlock || ev.InspectionLimit != "json_memory" || ev.LimitAction != "would_block" || !strings.Contains(ev.LimitExplanation(), "not blocked (learning/report mode)") {
		t.Fatalf("%+v: %s", ev, ev.LimitExplanation())
	}
	if st, ok := find(s, "app.example"); ok && (st.Open != 0 || len(st.Findings) != 0) {
		t.Fatalf("nothing to decide here: %+v", st.Findings)
	}
}

// Whoever chose to check only the start of large app data gets no message per
// request. Everything nobody chose keeps its message.
func TestChosenPartialCheckSendsNoMessage(t *testing.T) {
	got := make(chan alerts.Alert, 8)
	receiver := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var a alerts.Alert
		json.NewDecoder(r.Body).Decode(&a)
		got <- a
	}))
	defer receiver.Close()
	big := `{"t":"` + strings.Repeat("text ", 20<<10) + `"}`
	for name, c := range map[string]struct {
		policy, contentType, body string
		messages                  int
		severity                  string
	}{
		"chosen":                        {config.OversizePrefix, "application/json", big, 0, "log"},
		"old default":                   {config.OversizeLegacy, "application/json", big, 1, ""},
		"chosen, uncheckable JSON":      {config.OversizePrefix, "application/json", nestedJSON("[", "]", 900), 1, ""},
		"chosen, large and uncheckable": {config.OversizePrefix, "application/json", strings.TrimSuffix(nestedJSON("[", "]", 700), "}") + `,"t":"` + strings.Repeat("text ", 20<<10) + `"}`, 1, ""},
		"chosen, too many fields":       {config.OversizePrefix, "application/json", manyFields(1200), 1, ""},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSvc(t, Options{MaintenanceEvery: -1})
			setMode(t, s, config.ModeBlock, func(cfg *config.Config) {
				cfg.StructuredOversize, cfg.UploadOversize, cfg.FieldOverflow = c.policy, config.OversizeLegacy, config.FieldOverflowPrefix
				cfg.Alerts.Enabled, cfg.Alerts.EngineHealth, cfg.Alerts.BurstCount = true, false, 0
				cfg.Alerts.Sinks = []alerts.Sink{{ID: "local", Format: "json", URL: receiver.URL}}
			})
			callSniff(t, s, payload("POST", "/api", c.body, withCType(c.contentType)))
			s.AlertTick()
			if len(got) != c.messages {
				t.Errorf("%d messages, want %d", len(got), c.messages)
			}
			for len(got) > 0 {
				<-got
			}
			ev := s.Events().List(events.Filter{Limit: 1})[0]
			if sev := ev.Severity; (sev == "log") != (c.severity == "log") {
				t.Errorf("severity %q", sev)
			}
			if name == "chosen" {
				text := ev.LimitExplanation()
				if strings.Contains(text, "Raise the host body limit") || !strings.Contains(text, "as set for this address or host") {
					t.Errorf("advice contradicts the chosen setting: %s", text)
				}
				if p := partialOf(t, s, "shop.example"); p.Body != 1 {
					t.Errorf("report must still count it: %+v", p)
				}
			}
		})
	}
}
