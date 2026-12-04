package admin

import (
	"encoding/json"
	"testing"
	"zoraxy-waf-plugin/internal/events"
)

func TestOpsLimitFindingAndChip(t *testing.T) {
	s, h := setup(t)
	for _, ev := range []events.Event{{ID: "body", Host: "shop.example", Method: "POST", Path: "/upload/123", InspectionLimit: "body", Action: "blocked"}, {ID: "fields", Host: "shop.example", Method: "POST", Path: "/upload/123", InspectionLimit: "fields", Action: "would_block"}, {ID: "word", Host: "shop.example", Method: "POST", Path: "/upload/word", InspectionLimit: "body", Action: "blocked"}, {ID: "plain", Host: "shop.example", Method: "POST", Path: "/upload/123", Action: "blocked"}} {
		s.Events().Add(ev)
	}
	w := call(h, "GET", "/ui/api/events?host=shop.example&method=POST&path_pattern=/upload/%7Bid%7D&limit_kind=body", "", "token", "")
	var rows []events.Event
	json.Unmarshal(w.Body.Bytes(), &rows)
	if w.Code != 200 || len(rows) != 1 || rows[0].ID != "body" {
		t.Fatalf("limit finding %d %s", w.Code, w.Body)
	}
	w = call(h, "GET", "/ui/api/events?action=limit", "", "token", "")
	json.Unmarshal(w.Body.Bytes(), &rows)
	if w.Code != 200 || len(rows) != 3 {
		t.Fatalf("over-limit chip %d %s", w.Code, w.Body)
	}
}
