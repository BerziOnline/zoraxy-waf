package admin

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/service"
)

type todoView struct {
	Possible, Local int
	Large           []largeBlock
}

func todoOf(t *testing.T, s *service.Service, h http.Handler) (todoView, []eventGroup, []eventGroup) {
	t.Helper()
	get := func(path string, into any) {
		t.Helper()
		w := call(h, "GET", "/ui/api/"+path, "", "trusted", "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), into) != nil {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	var v todoView
	var rule, size []eventGroup
	get("decision-activity", &v)
	get("event-groups?possible=1", &rule)
	get("event-groups?possible=size", &size)
	return v, rule, size
}

func blockedUpload(id, path, ip string, at time.Time) events.Event {
	return events.Event{ID: id, Time: at, Host: "studio.example", Method: "POST", Path: path, Action: events.ActionBlocked, Status: 413, ContentClass: "upload", InspectionLimit: "body", BodyCut: true, BodyLimitBytes: 64 << 10, ClientIP: ip, ClientIPChecked: true, UserAgent: "Mozilla/5.0"}
}

func strictSizes(t *testing.T, s *service.Service, change func(*config.Config)) {
	t.Helper()
	if _, err := s.Apply(func(c *config.Config) error {
		c.UploadOversize, c.StructuredOversize = config.OversizeReject, config.OversizeReject
		if change != nil {
			change(c)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// An app whose uploads the WAF refuses must show up under To do, not only
// requests that a rule stopped.
func TestBlockedUploadFromOwnNetworkIsATask(t *testing.T) {
	s, h := setup(t)
	strictSizes(t, s, nil)
	now := time.Now().UTC().Add(-time.Hour)
	s.Events().Add(blockedUpload("a1", "/photo/albums/summer/upload", "192.168.1.8", now))
	s.Events().Add(blockedUpload("a2", "/photo/albums/summer/upload", "192.168.1.9", now.Add(time.Minute)))
	s.Events().Add(blockedUpload("b1", "/photo/albums/family/upload", "192.168.1.8", now.Add(2*time.Minute)))
	s.Events().Add(blockedUpload("out", "/upload.php", "198.51.100.7", now)) // a scanner on the internet is no task
	broken := blockedUpload("pause", "/slow", "192.168.1.8", now)
	broken.Status, broken.InspectionLimit = 408, "body_wait" // nothing to decide
	s.Events().Add(broken)
	v, rule, size := todoOf(t, s, h)
	if len(v.Large) != 2 || v.Possible != 0 || len(rule) != 0 || len(size) != 3 {
		t.Fatalf("large %+v possible %d rule %d size %d", v.Large, v.Possible, len(rule), len(size))
	}
	if x := v.Large[0]; x.ID != "b1" || x.Path != "/photo/albums/family/upload" || x.Count != 1 || x.Kind != "upload" || x.LimitKB != 64 || x.Client != "192.168.1.8" {
		t.Errorf("newest first, with what the card needs: %+v", x)
	}
	if x := v.Large[1]; x.ID != "a2" || x.Count != 2 || x.Clients != 2 {
		t.Errorf("both clients of one address together: %+v", x)
	}
	if list := s.FalseBlocks(); len(list) != 0 {
		t.Errorf("a size block has its own alert: %+v", list)
	}
	// An older entry without a proven address in the same group hides nothing.
	unproven := blockedUpload("b0", "/photo/albums/family/upload", "192.168.1.8", now.Add(time.Second))
	unproven.ClientIPChecked = false
	s.Events().Add(unproven)
	if v, _, _ := todoOf(t, s, h); len(v.Large) != 2 {
		t.Fatalf("task lost: %+v", v.Large)
	}
	// Allowed for every app at once: both tasks are done.
	strictSizes(t, s, func(c *config.Config) {
		c.PathBudgets = append(c.PathBudgets, config.PathBudget{ID: "wide", Host: "studio.example", Method: "POST", Path: "/photo/albums/{any}/upload", UploadOversize: config.OversizePrefix, CreatedAt: now, ExpiresAt: now.Add(1000 * time.Hour)})
	})
	if v, _, size := todoOf(t, s, h); len(v.Large) != 0 || len(size) != 0 {
		t.Errorf("solved tasks must go at once: %+v", v.Large)
	}
}

// A task ends when the admin decided: allowed by an exception, or kept
// blocked. It must not stay under To do until the event log rotates.
func TestDecidedRequestsLeaveTheTodoList(t *testing.T) {
	s, h := setup(t)
	now := time.Now().UTC().Add(-time.Hour)
	hit := func(id, path string) events.Event {
		return events.Event{ID: id, Time: now, Host: "forms.example", Method: "POST", Path: path, Action: events.ActionBlocked, Status: 403, ClientIP: "192.168.1.8", ClientIPChecked: true, ClientIPVerified: true, Matches: []engine.Match{{RuleID: 933210, Targets: []string{"ARGS:note"}}}}
	}
	s.Events().Add(hit("allow1", "/save"))
	s.Events().Add(hit("keep1", "/test"))
	if v, rule, _ := todoOf(t, s, h); v.Possible != 2 || len(rule) != 2 || len(s.FalseBlocks()) != 2 {
		t.Fatalf("two open: %+v", v)
	}
	if _, err := s.Apply(func(c *config.Config) error {
		c.Exceptions = append(c.Exceptions, config.Exception{ID: "x", RuleID: 933210, Host: "forms.example", ExactHost: true, Method: "POST", Path: "/save", PathSyntax: 2, Argument: "note", Reason: "reviewed", CreatedAt: now, ExpiresAt: now.Add(1000 * time.Hour)})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if v, rule, _ := todoOf(t, s, h); v.Possible != 1 || v.Local != 1 || len(rule) != 1 || rule[0].ID != "keep1" {
		t.Fatalf("the excepted request is done: %+v %+v", v, rule)
	}
	state := func(id string) (out struct{ Task, Kept bool }) {
		t.Helper()
		w := call(h, "GET", "/ui/api/events/keep?id="+id, "", "trusted", "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal(w.Code, w.Body)
		}
		return
	}
	if x := state("keep1"); !x.Task || x.Kept {
		t.Fatalf("open: %+v", x)
	}
	if x := state("allow1"); x.Task || x.Kept {
		t.Fatalf("solved: %+v", x)
	}
	post := func(body string, want int) {
		t.Helper()
		if w := call(h, "POST", "/ui/api/events/keep", body, "trusted", "trusted"); w.Code != want {
			t.Fatal(w.Code, w.Body)
		}
	}
	post(`{"id":"nope","keep":true}`, 404)
	post(`{"id":"keep1"}`, 400)
	post(`{"id":"keep1","keep":true}`, 200)
	if v, rule, _ := todoOf(t, s, h); v.Possible != 0 || len(rule) != 0 || len(s.FalseBlocks()) != 0 {
		t.Fatalf("kept blocked: no task, no alert: %+v", v)
	}
	again := hit("keep2", "/test") // the same request again asks nothing new
	again.Time = now.Add(time.Minute)
	s.Events().Add(again)
	if x := state("keep1"); x.Task || !x.Kept {
		t.Fatalf("kept: %+v", x)
	}
	// The decision survives a restart of the page's handler.
	if k := openKeptBlocks(s.DataDir()); len(k.m) != 1 {
		t.Fatalf("stored decisions: %+v", k.m)
	}
	post(`{"id":"keep1","keep":false}`, 200)
	if v, _, _ := todoOf(t, s, h); v.Possible != 1 {
		t.Fatalf("asked again: %+v", v)
	}
}

// The task opens a request that is still refused, not a newer one of the same
// kind that is allowed by now.
func TestLargeTaskOpensARequestThatIsStillRefused(t *testing.T) {
	s, h := setup(t)
	now := time.Now().UTC().Add(-time.Hour)
	strictSizes(t, s, func(c *config.Config) {
		c.PathBudgets = append(c.PathBudgets, config.PathBudget{ID: "one", Host: "studio.example", Method: "POST", Path: "/teams/123/files", UploadOversize: config.OversizePrefix, CreatedAt: now, ExpiresAt: now.Add(1000 * time.Hour)})
	})
	s.Events().Add(blockedUpload("open", "/teams/456/files", "192.168.1.8", now))
	s.Events().Add(blockedUpload("done", "/teams/123/files", "192.168.1.8", now.Add(time.Minute)))
	if v, _, _ := todoOf(t, s, h); len(v.Large) != 1 || v.Large[0].ID != "open" {
		t.Fatalf("%+v", v.Large)
	}
}
