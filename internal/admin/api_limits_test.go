package admin

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/events"
)

func TestAPILimits(t *testing.T) {
	s, h := setup(t)
	for i := 0; i < 501; i++ {
		s.Events().Add(events.Event{ID: fmt.Sprint(i), Host: "shop.example"})
	}
	for _, endpoint := range []string{"events", "export"} {
		for _, n := range []int{200, 500, 10000, 10001} {
			w := call(h, "GET", fmt.Sprintf("/ui/api/%s?limit=%d", endpoint, n), "", "token", "")
			if n == 10001 {
				if w.Code != 400 {
					t.Fatal(w.Code)
				}
				continue
			}
			if w.Code != 200 {
				t.Errorf("%s limit=%d: %d %s", endpoint, n, w.Code, w.Body)
				continue
			}
			count := 0
			if endpoint == "events" {
				var rows []events.Event
				json.Unmarshal(w.Body.Bytes(), &rows)
				count = len(rows)
			} else {
				count = strings.Count(w.Body.String(), "\n")
			}
			if count != min(n, 501) {
				t.Errorf("%s limit %d returned %d", endpoint, n, count)
			}
		}
	}
}
