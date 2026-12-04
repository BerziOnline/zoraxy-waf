package service

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

func TestMattermostV4RFIScope(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock)
	if _, err := s.ApplyProfile("shop.example", "mattermost", true, s.Current().Revision); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ method, path, body string }{
		{"POST", "/api/v4/posts", `{"message":"https://example.org/x can you check this?"}`},
		{"PUT", "/api/v4/posts/abc123/patch", `{"message":"https://example.org/x can you check this?"}`},
		{"PATCH", "/plugins/focalboard/api/v2/boards/abc123/blocks/def456", `{"title":"https://example.org/x can you check this?"}`},
		{"POST", "/plugins/focalboard/api/v2/boards/abc123/blocks", `[{"title":"https://example.org/x can you check this?"}]`},
	}
	for _, tc := range cases {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			app := func(path string) wire.InspectPayload {
				p := payload(tc.method, path, tc.body, withCType("application/json"))
				p.BodyIncluded = true
				return p
			}
			for _, suffix := range []string{"", "?client=app"} {
				if code, _ := postSniff(t, s, app(tc.path+suffix)); code != wire.SniffSkip {
					t.Fatalf("profile did not allow %s, code %d", tc.path+suffix, code)
				}
			}
			p := app(tc.path)
			p.Host, p.Hostname = "alias.example", "alias.example" // keep same route ID
			if code, _ := postSniff(t, s, p); code != wire.SniffDeny {
				t.Fatal("profile leaked to route alias", code)
			}
			if code, _ := postSniff(t, s, app("/unrelated")); code != wire.SniffDeny {
				t.Fatal("profile leaked to other path", code)
			}
		})
	}
	// No terminal-* entry: a whole-post update and deeper post paths keep 931120.
	for _, path := range []string{"/api/v4/posts/abc123", "/api/v4/posts/abc123/comments"} {
		p := payload("PUT", path, cases[0].body, withCType("application/json"))
		p.BodyIncluded = true
		if code, _ := postSniff(t, s, p); code != wire.SniffDeny {
			t.Fatal("RFI exemption widened to", path, code)
		}
	}
	// Interior board placeholder must refuse backend path-normalisation ambiguity.
	for _, id := range []string{"", ".", "..", "%2f", "%2e", "%5c", "x/y"} {
		p := payload("POST", "/plugins/focalboard/api/v2/boards/"+id+"/blocks", cases[3].body, withCType("application/json"))
		p.BodyIncluded = true
		if code, _ := postSniff(t, s, p); code != wire.SniffDeny {
			t.Fatal("unsafe placeholder accepted", id, code)
		}
	}
}

func TestRFIShapeNeverEntersProposalOrNoticeSummary(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	_, err := s.Apply(func(c *config.Config) error {
		c.Exceptions = []config.Exception{{ID: "rfi", Host: "private.example", Method: "POST", Path: "/api/v4/posts", Argument: "json.message", RuleID: 931120, Reason: "Local review", CreatedAt: s.Now(), NoExpiry: true}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	before, err := s.PreviewShare("rfi", "mattermost")
	if err != nil {
		t.Fatal(err)
	}
	ev := events.Event{ID: "shape", Time: time.Now(), Host: "private.example", Method: "POST", Path: "/api/v4/posts", Action: events.ActionBlocked, Matches: []engine.Match{{RuleID: 931120, Targets: []string{"ARGS:json.message"}}}}
	// The burst notice callback has the same output regardless of the local flag.
	s.Events().Add(ev)
	notice := s.burstSummary(ev.Time.Add(-time.Minute))
	for _, v := range []bool{true, false} {
		// A fresh copy per store: the event store's writer marshals the stored
		// matches asynchronously, so an event handed to Add must not be mutated.
		shaped := ev
		shaped.Matches = []engine.Match{{RuleID: 931120, Targets: []string{"ARGS:json.message"}, ValueSpaces: &v}}
		// Separate service gives the same event count, not an accumulated summary.
		other := newSvc(t, Options{MaintenanceEvery: -1})
		other.Events().Add(shaped)
		if got := other.burstSummary(shaped.Time.Add(-time.Minute)); !reflect.DeepEqual(got, notice) {
			t.Fatal("value shape changed outbound notice summary")
		}
	}
	s.Learning().Record(ev.Host, ev, true)
	after, err := s.PreviewShare("rfi", "mattermost")
	if err != nil || before.Body != after.Body || before.Fingerprint != after.Fingerprint {
		t.Fatal("local match shape changed proposal", err)
	}
	if strings.Contains(after.Body, "value_spaces") {
		t.Fatal("shape left installation")
	}
	var q map[string]any
	_ = json.Unmarshal([]byte(after.Body), &q)
	q["value_spaces"] = true
	b, _ := json.Marshal(q)
	if _, err := community.ParseProposal(b); err == nil {
		t.Fatal("proposal accepted private shape key")
	}
}
