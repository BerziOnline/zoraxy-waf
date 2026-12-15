package admin

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

func TestDecisionCacheBoundsNewestAndReusesChangedGeneration(t *testing.T) {
	s := events.NewStore(t.TempDir(), 10002, 1024*1024, 1)
	defer s.Close()
	for i := 0; i <= 10000; i++ {
		s.Add(events.Event{ID: strconv.Itoa(i), Time: time.Unix(int64(i), 0)})
	}
	c := new(decisionCache)
	v := c.read(s)
	if len(v.rows) != 10000 || v.rows[0].ID != "10000" || v.rows[9999].ID != "1" {
		t.Errorf("window %d, first %s, last %s", len(v.rows), v.rows[0].ID, v.rows[len(v.rows)-1].ID)
	}
	s.Add(events.Event{ID: "newest", Time: time.Now()})
	if c.read(s) != v {
		t.Error("rebuilt for a generation change within one poll interval")
	}
	// One poll later the grouped Events tab (default view) must show it: a
	// 30-second reuse hid a just-blocked request from the admin (smoke flake).
	c.view.built = time.Now().Add(-decisionRefresh - time.Millisecond)
	if w := c.read(s); w == v || w.rows[0].ID != "newest" {
		t.Errorf("new event not visible after one poll interval: rebuilt=%t", w != v)
	}
	if decisionRefresh > 3*time.Second {
		t.Errorf("decision view may lag %s behind the 3-second Events poll", decisionRefresh)
	}
}

func TestActivityUsesOnlyRecordedMatchesAndRecurringOrLocalGroups(t *testing.T) {
	s, h := setup(t)
	start := time.Date(2026, 1, 1, 14, 0, 0, 0, time.UTC)
	e := events.Event{ID: "a", Time: start, Host: "forms.example", Path: "/save", Method: "POST", Action: "blocked", ClientIPVerified: true, ClientIP: "192.0.2.1", Matches: []engine.Match{{RuleID: 933210}}, Exceptions: []string{"note"}}
	s.Events().Add(e)
	e.ID = "b"
	e.Time = start.Add(time.Hour)
	s.Events().Add(e)
	get := func(path string, into any) {
		t.Helper()
		w := call(h, "GET", "/ui/api/"+path, "", "trusted", "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), into) != nil {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	var activity struct {
		Since      *time.Time
		Possible   int
		Exceptions map[string]time.Time
		Addresses  map[string]time.Time
	}
	// Across midnight, from the same internet client: never a recommendation.
	midnight := e
	midnight.Path = "/midnight"
	midnight.Exceptions = nil
	midnight.Time = start.Add(9*time.Hour + 59*time.Minute)
	midnight.ID = "before-midnight"
	s.Events().Add(midnight)
	midnight.Time = midnight.Time.Add(2 * time.Minute)
	midnight.ID = "after-midnight"
	s.Events().Add(midnight)
	e.ID = "c"
	e.Time = start.Add(24 * time.Hour)
	e.Exceptions = nil
	e.PathBudgetID = "files"
	s.Events().Add(e)
	e.ID = "second-client"
	e.ClientIP = "192.0.2.2"
	s.Events().Add(e)
	e.ID = "d"
	e.Path = "/upload"
	e.ClientIP = "192.168.1.8"
	e.ClientIPChecked = true
	e.ClientIPVerified = true
	s.Events().Add(e)
	e.ID = "scan"
	e.Matches = []engine.Match{{RuleID: 913100}}
	s.Events().Add(e)
	get("decision-activity", &activity)
	if activity.Since == nil || !activity.Since.Equal(start) {
		t.Fatalf("oldest event in the match window: got %v, want %v", activity.Since, start)
	}
	var groups []eventGroup
	get("event-groups?possible=1", &groups)
	if activity.Possible != 3 || len(groups) != 3 || !activity.Addresses["files"].Equal(e.Time) || !activity.Exceptions["note"].Equal(start.Add(time.Hour)) {
		t.Fatal(activity, groups)
	}
}
