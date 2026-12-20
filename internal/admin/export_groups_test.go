package admin

import (
	"bufio"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

// With "Group similar" on, the export holds the groups the list shows (one
// line per group with its count), not the newest single events.
func TestExportOfTheGroupedListHoldsItsGroups(t *testing.T) {
	s, h := setup(t)
	start := time.Now().Add(-time.Hour)
	for i := range 5 {
		s.Events().Add(events.Event{ID: "same" + string(rune('a'+i)), Time: start.Add(time.Duration(i) * time.Minute), Host: "shop.example", Path: "/search", Method: "GET", Action: "blocked", ClientIP: "203.0.113.7", Matches: []engine.Match{{RuleID: 941100}}})
	}
	s.Events().Add(events.Event{ID: "other", Time: start.Add(10 * time.Minute), Host: "shop.example", Path: "/login", Method: "POST", Action: "blocked", ClientIP: "203.0.113.8", Matches: []engine.Match{{RuleID: 942100}}})
	// Outside the list's filters: another host, another result. Neither may reach the export.
	s.Events().Add(events.Event{ID: "elsewhere", Time: start.Add(11 * time.Minute), Host: "api.example", Path: "/search", Method: "GET", Action: "blocked", ClientIP: "203.0.113.9", Matches: []engine.Match{{RuleID: 941100}}})
	s.Events().Add(events.Event{ID: "notblocked", Time: start.Add(12 * time.Minute), Host: "shop.example", Path: "/report", Method: "GET", Action: "would_block", ClientIP: "203.0.113.10", Matches: []engine.Match{{RuleID: 930120}}})
	lines := func(path string) []map[string]any {
		t.Helper()
		w := call(h, "GET", path, "", "trusted", "")
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		var out []map[string]any
		sc := bufio.NewScanner(strings.NewReader(w.Body.String()))
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			out = append(out, m)
		}
		return out
	}
	single := lines("/ui/api/export?action=blocked&host=shop.example")
	grouped := lines("/ui/api/export?action=blocked&host=shop.example&grouped=1")
	if len(single) != 6 {
		t.Fatalf("single events: %d", len(single))
	}
	if len(grouped) != 2 {
		t.Fatalf("grouped export: %d lines, want the 2 groups the list shows", len(grouped))
	}
	counts := map[float64]bool{}
	for _, g := range grouped {
		c, _ := g["count"].(float64)
		counts[c] = true
	}
	if !counts[5] || !counts[1] {
		t.Fatalf("group counts: %v", counts)
	}
	for _, g := range grouped {
		if g["host"] != "shop.example" || g["action"] != "blocked" {
			t.Fatalf("group outside the filters: %v %v", g["host"], g["action"])
		}
	}
	if all := lines("/ui/api/export?grouped=1"); len(all) != 4 {
		t.Fatalf("unfiltered grouped export: %d groups, want 4", len(all))
	}
	w := call(h, "GET", "/ui/api/export?grouped=1", "", "trusted", "")
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, "waf-event-groups.jsonl") {
		t.Fatalf("file name: %q", cd)
	}
}
