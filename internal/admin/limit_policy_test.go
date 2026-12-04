package admin

import (
	"encoding/json"
	"testing"
)

func TestLimitPolicyAPIReadOnlyAndCSRF(t *testing.T) {
	s, h := setup(t)
	before := s.Current().Revision
	w := call(h, "GET", "/ui/api/limits?host=app.example", "", "trusted", "")
	if w.Code != 200 {
		t.Fatalf("limits endpoint: %d %s", w.Code, w.Body)
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"observations", "recommended", "calibration", "config_revision"} {
		if got[k] == nil {
			t.Error("missing", k)
		}
	}
	if s.Current().Revision != before {
		t.Fatal("GET applied recommendation")
	}
	if w := call(h, "POST", "/ui/api/limits", "{}", "trusted", ""); w.Code < 400 {
		t.Fatal("unconfirmed mutation", w.Code)
	}
}
