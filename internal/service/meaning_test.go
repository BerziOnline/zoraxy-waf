package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

func fromOwnNetwork(p *wire.InspectPayload) {
	p.ClientIP, p.RemoteAddr = "192.168.1.8", "192.168.1.8:4000"
}

// Live counting: only a rule hit from outside is an attack in the overview
// and its rankings.
func TestCountersKeepAttacksOwnAppsAndLimitsApart(t *testing.T) {
	s := newSvc(t, Options{})
	setMode(t, s, config.ModeBlock, func(c *config.Config) {
		c.UploadOversize, c.StructuredOversize = config.OversizeReject, config.OversizeReject
	})
	callInspect(t, s, payload("GET", attackQueries["sqli-or"], ""))
	callInspect(t, s, payload("GET", attackQueries["sqli-or"], "", fromOwnNetwork))
	callInspect(t, s, payload("POST", "/upload", "a=b", truncated()))
	callInspect(t, s, payload("GET", "/", ""))
	c := s.History().Summary(time.Local).H24
	if c.Flagged() != 3 || c.Attacks() != 1 || c.Own != 1 || c.Limited != 1 || c.Allowed != 1 {
		t.Fatalf("%+v", c)
	}
	now := time.Now()
	r := s.Tally().Period(now.AddDate(0, 0, -1), now.AddDate(0, 0, 1), 5)
	if r.Attacks != 1 || len(r.IPs) != 1 || r.IPs[0].IP != "203.0.113.10" || len(r.Categories) != 1 {
		t.Fatalf("%+v", r)
	}
	// Every number lists exactly its requests.
	for meaning, n := range map[string]uint64{events.MeansAttack: c.Attacks(), events.MeansOwn: c.Own, events.MeansLimit: c.Limited} {
		if list := s.Events().List(events.Filter{Action: "blocked,would_block", Meaning: meaning}); uint64(len(list)) != n {
			t.Errorf("%s: %d listed, %d counted", meaning, len(list), n)
		}
	}
}

// The first start after the update sorts what the event log holds, so the
// overview is right at once and not only after 30 days.
func TestUpdateSortsStoredCounters(t *testing.T) {
	dir := t.TempDir()
	at := time.Now().Add(-26 * time.Hour).Truncate(time.Hour).Add(time.Minute)
	sqli := []engine.Match{{RuleID: 942100, Message: "SQL Injection"}}
	list := []events.Event{
		{ID: "a", Action: "blocked", Status: 403, ClientIP: "198.51.100.7", ClientIPChecked: true, Matches: sqli},
		{ID: "b", Action: "blocked", Status: 403, ClientIP: "192.168.1.8", ClientIPChecked: true, Matches: sqli},
		{ID: "c", Action: "blocked", Status: 413, InspectionLimit: "body", ClientIP: "198.51.100.7", ClientIPChecked: true},
		{ID: "d", Action: "blocked", Status: 429, InspectionLimit: "client_share", NotInspected: true, Coverage: "unknown", ClientIP: "198.51.100.7", ClientIPChecked: true, CoalescedCount: 4},
	}
	f, err := os.Create(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range list {
		ev.Time, ev.Host = at, "app.example"
		b, _ := json.Marshal(ev)
		_, _ = f.Write(append(b, '\n'))
	}
	_ = f.Close()
	write := func(name string, v any) {
		t.Helper()
		b, _ := json.Marshal(v)
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("history.json", map[string]any{"version": 1, "hours": []map[string]any{{"t": at.Unix() / 3600 * 3600, "allowed": 9, "blocked": 7}}})
	day := at.In(time.Local).Format(time.DateOnly)
	stat := func(n int) map[string]any { return map[string]any{"n": n} }
	write("tally/"+day+".json", map[string]any{"version": 1, "day": day, "data": map[string]any{
		"ips":   map[string]any{"198.51.100.7": map[string]any{"n": 2, "f": at.Unix(), "l": at.Unix(), "c": "NL"}, "192.168.1.8": map[string]any{"n": 1, "f": at.Unix(), "l": at.Unix()}},
		"hosts": map[string]any{"app.example": stat(3)}, "cats": map[string]any{"SQL injection": stat(2), "Unknown": stat(1)}}})

	check := func(s *Service) {
		t.Helper()
		c := s.History().Window(at.Add(-time.Hour), at.Add(time.Hour))
		if c.Flagged() != 7 || c.Attacks() != 1 || c.Own != 1 || c.Limited != 5 || c.Allowed != 9 {
			t.Fatalf("%+v", c)
		}
		r := s.Tally().Period(at.AddDate(0, 0, -1), at.AddDate(0, 0, 1), 5)
		if r.Attacks != 1 || len(r.IPs) != 1 || r.IPs[0].Country != "NL" || len(r.Categories) != 1 || r.Categories[0].Key != "SQL injection" {
			t.Fatalf("%+v", r)
		}
	}
	s, err := New(Options{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	check(s)
	s.Close()
	check(newSvc(t, Options{DataDir: dir})) // the second start changes nothing
}
