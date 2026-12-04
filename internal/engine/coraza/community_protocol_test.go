package coraza

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"zoraxy-waf-plugin/internal/engine"
)

func variant(t *testing.T, rule int, protocol, media string) engine.Exclusion {
	t.Helper()
	var x engine.Exclusion
	// JSON keeps this test executable before the variant fields exist.
	b, _ := json.Marshal(map[string]any{"RuleID": rule, "Protocol": protocol, "MediaType": media})
	if err := json.Unmarshal(b, &x); err != nil {
		t.Fatal(err)
	}
	return x
}
func TestSafeEmptyBodyVariant(t *testing.T) {
	e, err := New([]int{1}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, tc := range []struct {
		name, body string
		header     map[string][]string
		want       bool
	}{
		{"empty", "", map[string][]string{}, false},
		{"zero", "", map[string][]string{"Content-Length": {"0"}}, false},
		{"body-no-length-benign", `{"x":"hello"}`, map[string][]string{"Content-Type": {"application/json"}}, true},
		{"body-no-length", `{"x":"1' OR 1=1-- -"}`, map[string][]string{"Content-Type": {"application/json"}}, true},
		{"claimed-empty-with-body", `{"x":"1' OR 1=1-- -"}`, map[string][]string{"Content-Type": {"application/json"}, "Content-Length": {"0"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &engine.Request{Method: "POST", RawURI: "/api/auth/validateToken", Host: "app.example", Proto: "HTTP/1.1", Header: tc.header, Body: []byte(tc.body)}
			r.Header["User-Agent"] = []string{"Mozilla/5.0"}
			r.Header["Accept"] = []string{"*/*"}
			d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, Exclusions: []engine.Exclusion{variant(t, 920180, "empty-body", "")}})
			if err != nil || d.Interrupted != tc.want {
				t.Fatalf("%+v %v", d, err)
			}
			if tc.body != "" {
				found := false
				for _, m := range d.Matches {
					if m.RuleID == 920180 || m.RuleID/1000 == 942 {
						found = true
					}
				}
				if !found {
					t.Fatal("body neither blocked for framing nor inspected", d)
				}
			}
		})
	}
}
func TestSafeMediaVariantInspectsBody(t *testing.T) {
	e, err := New([]int{1}, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, tc := range []struct {
		name, body, ct string
		want           bool
	}{
		{"benign", `{"message":"hello"}`, "application/csp-report; charset=utf-8", false},
		{"malformed", `not-json`, "application/csp-report", true},
		{"attack", `{"message":"1' OR 1=1-- -"}`, "application/csp-report; charset=utf-8", true},
		{"different-type", `{"message":"hello"}`, "application/x-private", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &engine.Request{Method: "POST", RawURI: "/api/items", Host: "app.example", Header: map[string][]string{"Content-Type": {tc.ct}, "Content-Length": {strconv.Itoa(len(tc.body))}, "User-Agent": {"Mozilla/5.0"}, "Accept": {"*/*"}}, Body: []byte(tc.body)}
			d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, Exclusions: []engine.Exclusion{variant(t, 920420, "body-form", "")}})
			if err != nil || d.Interrupted != tc.want {
				t.Fatalf("%+v %v", d, err)
			}
			if tc.name == "attack" {
				found := false
				for _, m := range d.Matches {
					if m.RuleID/1000 == 942 {
						found = true
					}
				}
				if !found {
					t.Fatal("allowed type hid attack", d)
				}
			}
		})
	}
}
