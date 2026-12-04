package coraza

import (
	"context"
	"testing"
	"zoraxy-waf-plugin/internal/engine"
)

func TestTruncatedMediaKeeps920420(t *testing.T) {
	e, err := New([]int{1}, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, truncated := range []bool{false, true} {
		r := &engine.Request{Method: "POST", RawURI: "/api/items", Host: "app.example", Header: map[string][]string{"Content-Type": {"application/csp-report"}, "User-Agent": {"Mozilla/5.0"}, "Accept": {"*/*"}}, Body: []byte(`{"message":"hello"}`), BodyTruncated: truncated}
		x := variant(t, 920420, "body-form", "")
		d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, Exclusions: []engine.Exclusion{x}})
		if err != nil {
			t.Fatal(err)
		}
		if got := hasRuleInRange(d, 920420, 920420); got != truncated {
			t.Errorf("truncated=%v: 920420 present=%v; %+v", truncated, got, d)
		}
	}
}
