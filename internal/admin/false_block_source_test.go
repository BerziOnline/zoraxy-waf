package admin

import (
	"encoding/json"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

// The false-block alert uses the same rule as the Overview's "flagged
// requests": one entry per request pattern, all clients together.
func TestFalseBlockSourceFollowsFlaggedRequests(t *testing.T) {
	s, _ := setup(t)
	start := time.Date(2026, 1, 1, 14, 0, 0, 0, time.UTC)
	e := events.Event{ID: "a", Time: start, Host: "forms.example", Path: "/save", Method: "POST", Action: "blocked", ClientIPVerified: true, ClientIP: "192.0.2.1", Matches: []engine.Match{{RuleID: 933210, Targets: []string{"ARGS:note"}}}}
	s.Events().Add(e)
	e.ID, e.Time = "b", start.Add(time.Hour)
	s.Events().Add(e)
	e.ID, e.Time = "c", start.Add(25*time.Hour)
	s.Events().Add(e)
	e.ID, e.ClientIP = "second-client", "192.0.2.2"
	s.Events().Add(e)
	// One internet client only, within a day: not flagged.
	once := e
	once.ID, once.Path, once.ClientIP = "single", "/single", "198.51.100.9"
	s.Events().Add(once)
	local := e
	local.ID, local.Path, local.ClientIP, local.ClientIPChecked = "d", "/upload", "192.168.1.8", true
	s.Events().Add(local)
	scan := local
	scan.ID, scan.Matches = "scan", []engine.Match{{RuleID: 913100}}
	s.Events().Add(scan)

	list := s.FalseBlocks()
	if len(list) != 2 {
		t.Fatalf("want /save (two clients over a day) and /upload (own network), got %+v", list)
	}
	byPath := map[string]int{}
	for i, b := range list {
		byPath[b.Path] = i
		if b.Key == "" || b.Host != "forms.example" || b.Method != "POST" || b.Rule != 933210 || b.Where == "" {
			t.Errorf("entry incomplete: %+v", b)
		}
	}
	save, ok1 := byPath["/save"]
	upload, ok2 := byPath["/upload"]
	if !ok1 || !ok2 {
		t.Fatalf("paths wrong: %+v", list)
	}
	if b := list[save]; b.Local || b.LocalCount != 0 || b.Count != 4 || !b.Last.Equal(start.Add(25*time.Hour)) {
		t.Errorf("/save must sum both clients (4) and keep the newest time: %+v", b)
	}
	if b := list[upload]; !b.Local || b.Count != 1 || b.LocalCount != 1 {
		t.Errorf("/upload is from your own network: %+v", b)
	}
	if b := list[save]; b.DistinctSources != 2 || len(b.Sources) != 2 || b.Sources[0] != (alerts.Top{Key: "192.0.2.1", Count: 3}) || b.Sources[1] != (alerts.Top{Key: "192.0.2.2", Count: 1}) {
		t.Errorf("/save must name both clients, most requests first: %+v", b.Sources)
	}
	if b := list[upload]; b.DistinctSources != 1 || len(b.Sources) != 1 || b.Sources[0].Key != "192.168.1.8" {
		t.Errorf("/upload must name the local client: %+v", b.Sources)
	}
	if list[save].Key == list[upload].Key {
		t.Error("two patterns share one key")
	}
	for _, b := range s.FalseBlocks() {
		if b.Key != list[byPath[b.Path]].Key {
			t.Errorf("the key of %s must be stable", b.Path)
		}
	}
}

// A page loaded before the setting existed does not send false_blocks: its
// save keeps the stored value instead of switching the alert off.
func TestConfigFromAnOlderPageKeepsFalseBlocks(t *testing.T) {
	s, h := setup(t)
	put := func(c config.Config, older bool) {
		t.Helper()
		b, _ := json.Marshal(c)
		if older {
			var m map[string]json.RawMessage
			_ = json.Unmarshal(b, &m)
			var a map[string]json.RawMessage
			_ = json.Unmarshal(m["alerts"], &a)
			delete(a, "false_blocks")
			m["alerts"], _ = json.Marshal(a)
			b, _ = json.Marshal(m)
		}
		if w := call(h, "PUT", "/ui/api/config", string(b), "token", "token"); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	put(s.Current(), true)
	if !s.Current().Alerts.FalseBlocks {
		t.Fatal("an older page must not switch false-block alerts off")
	}
	c := s.Current()
	c.Alerts.FalseBlocks = false
	put(c, false)
	if s.Current().Alerts.FalseBlocks {
		t.Fatal("switching it off must be saved")
	}
	put(s.Current(), true)
	if s.Current().Alerts.FalseBlocks {
		t.Fatal("an older page must not switch it back on")
	}
}
