package admin

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

func TestSeenRequestsForANewException(t *testing.T) {
	s, h := setup(t)
	at := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	hit := func(id, path, action string, after time.Duration, matches ...engine.Match) events.Event {
		return events.Event{ID: id, Time: at.Add(after), Host: "forms.example", RouteID: "*.example", Method: "POST", Path: path, Action: action, Mode: "block",
			ClientIP: "203.0.113.9", UserAgent: "survey-form/4", Query: "secret=1", Matches: matches}
	}
	html := engine.Match{RuleID: 941160, Targets: []string{"ARGS:json.answers.3.text"}}
	strictSizes(t, s, func(c *config.Config) {
		c.Exceptions = append(c.Exceptions, config.Exception{ID: "x-done", RuleID: 941160, Host: "forms.example", ExactHost: true, Method: "POST", Path: "/done",
			Argument: "json.answers.*.text", PathSyntax: 2, Reason: "test", CreatedAt: at, ExpiresAt: time.Now().Add(24 * time.Hour)})
	})
	for _, ev := range []events.Event{
		hit("a1", "/feedback", events.ActionBlocked, 0, html, engine.Match{RuleID: 949110}),
		hit("a2", "/feedback", events.ActionWouldBlock, time.Minute, html, engine.Match{RuleID: 942100, Targets: []string{"ARGS:json.subject"}}),
		hit("done", "/done", events.ActionBlocked, 2*time.Minute, html),
		hit("scan", "/login", events.ActionBlocked, 3*time.Minute, engine.Match{RuleID: 913100, Targets: []string{"REQUEST_HEADERS:User-Agent"}}),
		hit("ok", "/fine", events.ActionAllowed, 4*time.Minute, html),
		hit("fields", "/many", events.ActionBlocked, 5*time.Minute, engine.Match{RuleID: config.FieldLimitRuleBody}),
		hit("score", "/score", events.ActionBlocked, 6*time.Minute, engine.Match{RuleID: 949110}),
	} {
		s.Events().Add(ev)
	}
	other := hit("o1", "/other", events.ActionBlocked, 7*time.Minute, html)
	other.Host, other.RouteID = "wiki.example", "wiki.example"
	s.Events().Add(other)

	get := func(query string) (a seenAnswer, body string) {
		t.Helper()
		w := call(h, "GET", "/ui/api/exceptions/seen"+query, "", "trusted", "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &a) != nil {
			t.Fatal(w.Code, w.Body)
		}
		return a, w.Body.String()
	}
	a, body := get("")
	paths := []string{}
	for _, r := range a.Requests {
		paths = append(paths, r.Path)
	}
	if strings.Join(paths, " ") != "/other /login /done /feedback" || a.Total != 4 || a.Truncated || a.Since == nil || a.Revision != s.Current().Revision {
		t.Fatalf("%v %+v", paths, a)
	}
	for _, private := range []string{"203.0.113.9", "survey-form", "secret", "client_ip", "user_agent"} {
		if strings.Contains(body, private) {
			t.Fatalf("%q must not be part of the answer: %s", private, body)
		}
	}
	r := a.Requests[3]
	if r.Count != 2 || r.Blocked != 1 || r.Open != 2 || r.Action != events.ActionWouldBlock || r.LastID != "a2" || r.RouteID != "*.example" || r.Local != 0 || r.Tests != 0 {
		t.Fatalf("%+v", r)
	}
	if len(r.Checks) != 2 || r.Checks[0].RuleID != 941160 || r.Checks[0].Argument != "json.answers.*.text" || r.Checks[0].Count != 2 || r.Checks[1].RuleID != 942100 {
		t.Fatalf("%+v", r.Checks)
	}
	if done := a.Requests[2]; done.Open != 0 {
		t.Fatalf("a saved exception covers it: %+v", done)
	}
	if scan := a.Requests[1]; scan.Tests != 1 || scan.Checks[0].Argument != "" {
		t.Fatalf("%+v", scan)
	}
	if a.Requests[0].RouteID != "" {
		t.Fatalf("a host without an alias needs no route: %+v", a.Requests[0])
	}
	b, _ := get("?host=wiki.example")
	if len(b.Requests) != 1 || b.Total != 1 || len(b.Hosts) != 2 || b.Hosts[0] != (seenHost{"wiki.example", 1}) || b.Hosts[1] != (seenHost{"forms.example", 3}) {
		t.Fatalf("%+v", b)
	}
	if w := call(h, "POST", "/ui/api/exceptions/seen", "{}", "trusted", "trusted"); w.Code != 405 {
		t.Fatal(w.Code)
	}
}

func TestSeenRequestsAreBounded(t *testing.T) {
	s, h := setup(t)
	at := time.Now().UTC().Add(-time.Hour)
	many := []string{}
	for i := range maxSeenChecks + 6 {
		many = append(many, fmt.Sprintf("ARGS:field%c%c", 'a'+i/26, 'a'+i%26))
	}
	letters := func(i int) string { return fmt.Sprintf("%c%c%c", 'a'+i/676, 'a'+i/26%26, 'a'+i%26) }
	for i := range maxSeenRequests + 3 {
		s.Events().Add(events.Event{ID: fmt.Sprint("e", i), Time: at.Add(time.Duration(i) * time.Second), Host: "forms.example", Method: "POST", Path: "/p/" + letters(i), Action: events.ActionBlocked,
			Matches: []engine.Match{{RuleID: 942100, Targets: many}}})
	}
	var a seenAnswer
	if w := call(h, "GET", "/ui/api/exceptions/seen", "", "trusted", ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &a) != nil {
		t.Fatal(w.Code)
	}
	if len(a.Requests) != maxSeenRequests || a.Total != maxSeenRequests+3 || !a.Truncated || a.Hosts[0].Requests != maxSeenRequests+3 {
		t.Fatal(len(a.Requests), a.Total, a.Truncated, a.Hosts)
	}
	if r := a.Requests[0]; r.Path != "/p/"+letters(maxSeenRequests+2) || len(r.Checks) != maxSeenChecks || r.MoreChecks != 6 {
		t.Fatal(r.Path, len(r.Checks), r.MoreChecks)
	}
}
