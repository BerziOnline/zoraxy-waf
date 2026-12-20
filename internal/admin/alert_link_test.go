package admin

import (
	"encoding/json"
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/events"
)

// A link from an alert selects exactly its event.
func TestEventsByIDForAlertLinks(t *testing.T) {
	s, h := setup(t)
	s.Events().Add(events.Event{ID: "0cbe5f0a1b2c3d4e", Host: "mm.example", Method: "POST", Path: "/api/v4/client_perf", Action: events.ActionBlocked})
	s.Events().Add(events.Event{ID: "1cbe5f0a1b2c3d4e", Host: "mm.example", Method: "POST", Path: "/api/v4/client_perf", Action: events.ActionBlocked})
	w := call(h, "GET", "/ui/api/events?id=0cbe5f0a1b2c3d4e", "", "token", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "0cbe5f0a1b2c3d4e") || strings.Contains(w.Body.String(), "1cbe5f0a1b2c3d4e") {
		t.Fatal(w.Code, w.Body)
	}
	for _, bad := range []string{"x", "0CBE5F0A1B2C3D4E", "0cbe5f0a1b%2F", strings.Repeat("a", 65)} {
		if w := call(h, "GET", "/ui/api/events?id="+bad, "", "token", ""); w.Code != 400 {
			t.Errorf("%q: %d", bad, w.Code)
		}
	}
}

// The page reports its address (learn); the admin pins one; both need the
// page's CSRF echo like every other change.
func TestAlertLinkEndpoint(t *testing.T) {
	_, h := setup(t)
	read := func() (base string, manual bool) {
		w := call(h, "GET", "/ui/api/alert-link", "", "token", "")
		var l struct {
			Base   string `json:"base"`
			Manual bool   `json:"manual"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &l) != nil {
			t.Fatal(w.Code, w.Body)
		}
		return l.Base, l.Manual
	}
	if w := call(h, "POST", "/ui/api/alert-link", `{"base":"http://10.0.0.5:8000/plugin.ui/x/ui/","learn":true}`, "token", ""); w.Code != 403 {
		t.Fatalf("change without CSRF echo: %d", w.Code)
	}
	if w := call(h, "POST", "/ui/api/alert-link", `{"base":"http://10.0.0.5:8000/plugin.ui/x/ui/","learn":true}`, "token", "token"); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if base, manual := read(); base != "http://10.0.0.5:8000/plugin.ui/x/ui/" || manual {
		t.Fatal(base, manual)
	}
	if w := call(h, "POST", "/ui/api/alert-link", `{"base":"https://waf.example/plugin.ui/x/ui/"}`, "token", "token"); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	call(h, "POST", "/ui/api/alert-link", `{"base":"http://10.0.0.5:8000/plugin.ui/x/ui/","learn":true}`, "token", "token")
	if base, manual := read(); base != "https://waf.example/plugin.ui/x/ui/" || !manual {
		t.Fatal(base, manual)
	}
	if w := call(h, "POST", "/ui/api/alert-link", `{"base":"https://waf.example/a b"}`, "token", "token"); w.Code != 400 {
		t.Fatal(w.Code)
	}
}
