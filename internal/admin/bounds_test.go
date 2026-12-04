package admin

import (
	"encoding/json"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

func TestBounds(t *testing.T) {
	s, h := setup(t)
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	for i, d := range []time.Duration{-time.Second, 0, time.Second, 2 * time.Second} {
		s.Events().Add(events.Event{ID: string(rune('a' + i)), Time: now.Add(d), Host: "app.example", Method: "GET", Path: "/flow", Matches: []engine.Match{{RuleID: 942100}}})
	}
	query := "?host=app.example&method=GET&path_pattern=/flow&rule_ids=942100&since=2026-11-18T12:00:00Z&until=2026-11-18T12:00:01Z&limit=10000"
	w := call(h, "GET", "/ui/api/events"+query, "", "token", "")
	var rows []events.Event
	json.Unmarshal(w.Body.Bytes(), &rows)
	if w.Code != 200 || len(rows) != 2 || rows[0].ID != "c" || rows[1].ID != "b" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, q := range []string{"?until=invalid", "?since=2026-11-18T12:00:00Z&until=2026-11-17T12:00:00Z"} {
		w = call(h, "GET", "/ui/api/events"+q, "", "token", "")
		if w.Code != 400 {
			t.Fatal(w.Code, w.Body)
		}
	}
}
