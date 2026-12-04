package admin

import (
	"encoding/json"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/events"
)

func TestOldestKeptEventAPI(t *testing.T) {
	s, h := setup(t)
	read := func() *time.Time {
		t.Helper()
		w := call(h, "GET", "/ui/api/events-retention", "", "token", "")
		var v struct {
			Oldest *time.Time `json:"oldest_kept"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatalf("retention: %d %s", w.Code, w.Body)
		}
		return v.Oldest
	}
	if read() != nil {
		t.Fatal("empty log must have no oldest time")
	}
	old := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	s.Events().Add(events.Event{ID: "new", Time: old.Add(time.Hour)})
	s.Events().Add(events.Event{ID: "old", Time: old})
	if got := read(); got == nil || !got.Equal(old) {
		t.Fatalf("oldest: %v", got)
	}
}
