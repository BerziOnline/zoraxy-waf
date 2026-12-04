package admin

import (
	"encoding/json"
	"testing"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

func TestOpsSelfTestAPI(t *testing.T) {
	s, h := setup(t)
	before, _ := json.Marshal(s.Stats())
	w := call(h, "POST", "/ui/api/selftest", `{"host":"shop.example"}`, "token", "token")
	if w.Code != 200 {
		t.Fatalf("selftest endpoint: %d %s", w.Code, w.Body)
	}
	var result struct {
		Checks []struct {
			Name string `json:"name"`
			Pass bool   `json:"pass"`
		} `json:"checks"`
	}
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Checks) != 3 {
		t.Fatalf("checks: %s", w.Body)
	}
	after, _ := json.Marshal(s.Stats())
	if string(before) != string(after) {
		t.Fatal("selftest changed stats")
	}
}

func TestOpsFindingFilter(t *testing.T) {
	s, h := setup(t)
	for _, v := range []struct {
		id, method, path string
		rule             int
	}{{"match", "POST", "/api/items/123/token", 920420}, {"other-rule", "POST", "/api/items/123/token", 942100}, {"other-method", "GET", "/api/items/123/token", 920420}, {"empty", "POST", "/api/items//token", 920420}, {"nested", "POST", "/api/items/a/b/token", 920420}} {
		s.Events().Add(events.Event{ID: v.id, Host: "photo.example", Method: v.method, Path: v.path, Matches: []engine.Match{{RuleID: v.rule}}})
	}
	w := call(h, "GET", "/ui/api/events?host=photo.example&method=POST&path_pattern=/api/items/*/token&rule_ids=920180,920420", "", "token", "")
	var rows []events.Event
	json.Unmarshal(w.Body.Bytes(), &rows)
	if w.Code != 200 || len(rows) != 1 || rows[0].ID != "match" {
		t.Fatalf("finding filter: %d %s", w.Code, w.Body)
	}
	for _, u := range []string{"/ui/api/events/match", "/ui/api/events/match/suggestions"} {
		w = call(h, "GET", u, "", "token", "")
		if w.Code != 200 {
			t.Fatalf("detail %s: %d", u, w.Code)
		}
	}
}
