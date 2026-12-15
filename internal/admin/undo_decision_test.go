package admin

import (
	"encoding/json"
	"testing"
	"zoraxy-waf-plugin/internal/config"
)

func TestSaveReportsRestorableRevision(t *testing.T) {
	s, h := setup(t)
	b, err := json.Marshal(s.Current())
	if err != nil {
		t.Fatal(err)
	}
	w := call(h, "PUT", "/ui/api/config", string(b), "tok", "tok")
	if w.Code != 200 || w.Header().Get("X-WAF-Undo-Available") != "true" {
		t.Fatalf("save %d, undo %q", w.Code, w.Header().Get("X-WAF-Undo-Available"))
	}
}

func TestUndoDoesNotRemoveAnotherAdminsChange(t *testing.T) {
	s, h := setup(t)
	before := s.Current()
	save := func() {
		if _, err := s.Apply(func(c *config.Config) error { c.MaxBodyKB = 32; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	save()
	w := call(h, "POST", "/ui/api/changes/revert", `{"revision":0,"undo_revision":1}`, "tok", "tok")
	if w.Code != 200 || s.Current().MaxBodyKB != before.MaxBodyKB {
		t.Fatal(w.Code, w.Body)
	}
	save()
	w = call(h, "POST", "/ui/api/changes/revert", `{"revision":0,"undo_revision":1}`, "tok", "tok")
	if w.Code != 409 || s.Current().MaxBodyKB != 32 || s.Current().Revision != 3 {
		t.Fatal(w.Code, w.Body)
	}
}
