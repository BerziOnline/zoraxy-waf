package service

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/learning"
)

func TestStoredProtocol(t *testing.T) {
	now := time.Now()
	f := learning.Finding{Method: "GET", Path: "/api", FirstSeen: now, LastSeen: now, Rules: []learning.Rule{{ID: 920420}}}
	for _, tc := range []struct {
		name string
		more []engine.Match
		want bool
	}{{"header only", nil, true}, {"uncapped other match", []engine.Match{{RuleID: 942100, Targets: []string{"ARGS:q"}}}, false}, {"protocol field value", []engine.Match{{RuleID: 920270, Targets: []string{"ARGS:q"}}}, false}, {"unknown target", []engine.Match{{RuleID: 920270}}, false}, {"score evaluator is skipped", []engine.Match{{RuleID: 949110, Targets: []string{"TX:inbound_anomaly_score"}}}, true}} {
		t.Run(tc.name, func(t *testing.T) {
			ev := events.Event{Time: now, Method: "GET", Path: "/api", AnomalyScore: 5, Matches: append([]engine.Match{{RuleID: 920420, Targets: []string{"REQUEST_HEADERS:Content-Type"}}}, tc.more...)}
			b, _ := json.Marshal(findingEvidence(f, []events.Event{ev}))
			var e map[string]any
			json.Unmarshal(b, &e)
			if (e["protocol_only"] == true) != tc.want {
				t.Fatal(string(b))
			}
		})
	}
}
func TestClientEvidence(t *testing.T) {
	now := time.Now()
	f := learning.Finding{Method: "GET", Path: "/api", FirstSeen: now, LastSeen: now, Rules: []learning.Rule{{ID: 942100}}}
	rows := []events.Event{}
	for _, ip := range []string{"10.0.0.2", "::ffff:10.0.0.2"} {
		rows = append(rows, events.Event{ClientIPChecked: true, Time: now, Method: f.Method, Path: f.Path, ClientIP: ip, Matches: []engine.Match{{RuleID: 942100, Targets: []string{"ARGS:q"}}}})
	}
	e := findingEvidence(f, rows)
	if e.LocalClients != 0 || e.LocalSamples != 0 {
		t.Fatal("old events lack peer verification", e)
	}
	for i := range rows {
		rows[i].ClientIPVerified = true
	}
	e = findingEvidence(f, rows)
	if e.Clients != 1 || e.LocalClients != 1 || e.Samples != 2 {
		t.Fatal(e)
	}
}
func TestCappedWindow(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	s.ev.Close()
	s.ev = events.NewStore(t.TempDir(), 12000, 1<<24, 2)
	now := time.Now()
	for i := 0; i < 10010; i++ {
		ev := events.Event{ID: fmt.Sprint(i), Time: now, Host: "other.example", Method: "GET", Path: "/flow", ClientIP: "10.0.0.2", AnomalyScore: 5, Matches: []engine.Match{{RuleID: 942100, Targets: []string{"ARGS:q"}}}}
		if i%2 == 0 {
			ev.Host = "window.example"
			s.Learning().Record(ev.Host, ev, true)
		}
		s.ev.Add(ev)
	}
	s.ev.Close()
	hosts, _ := s.HostStatuses(0)
	for _, h := range hosts {
		if h.Host != "window.example" {
			continue
		}
		if len(h.Findings) != 1 {
			t.Fatal(h)
		}
		f := h.Findings[0]
		e := f.Evidence
		want := []string{}
		for _, ev := range s.ev.List(events.Filter{Limit: 10000}) {
			if ev.Host == h.Host {
				want = append(want, ev.ID)
			}
		}
		got := []string{}
		for _, ev := range s.ev.List(events.Filter{Host: h.Host, Method: f.Method, PathPattern: f.Path, RuleIDs: []int{942100}, Since: e.Since, Until: e.Until, Limit: e.Samples}) {
			got = append(got, ev.ID)
		}
		if !reflect.DeepEqual(got, want) || e.Samples != len(want) || e.Samples >= f.Count {
			t.Fatalf("evidence=%d lifetime=%d window=%d global=%d exact=%v", e.Samples, f.Count, len(got), len(want), reflect.DeepEqual(got, want))
		}
		return
	}
	t.Fatal("missing window host")
}
