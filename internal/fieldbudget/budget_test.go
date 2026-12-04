package fieldbudget

import (
	"strings"
	"testing"
)

func TestBudgetSuggestion(t *testing.T) {
	e := Evidence{}
	for _, n := range []int{1027, 1387, 1411, 1375, 1303} {
		e.Observe(n, false, 65536)
	}
	s := Suggest(Cost{MSPerField: 0.34, Samples: 5, Source: "measured"}, 2500, 1000, 10000, e)
	if s.Cap != 2500 || s.N != 2000 {
		t.Fatalf("want cap 2500 N 2000: %+v", s)
	}
	e.Observe(6395, true, 65536)
	s = Suggest(Cost{MSPerField: 0.34, Source: "measured", Samples: 5}, 2500, 1000, 10000, e)
	if s.N != 2000 || !strings.Contains(s.Warning, "parts of at most 2000 fields") || !strings.Contains(s.ByteWarning, "Only the first 64 KiB") {
		t.Fatal(s)
	}
	if !strings.Contains(s.Help, "URL and body each have this limit") {
		t.Fatal(s.Help)
	}
	if !strings.Contains(s.Notice(), "at least 6395") || !strings.Contains(s.Notice(), "'Check up to 2000 fields here' (≈ 680 ms)") {
		t.Fatal(s.Notice())
	}
}
func TestEstimateAndBounds(t *testing.T) {
	s := Suggest(Cost{}, 2500, 1000, 10000, Evidence{})
	if s.N != 2000 || s.Cost.Source != "estimate" || s.Cost.MSPerField != 0.5 || s.Cost.Samples != 0 {
		t.Fatal(s)
	}
	if !strings.Contains(s.CostLine, "estimate, no measurements yet") {
		t.Fatal(s)
	}
	for _, tc := range []struct {
		ms                              float64
		timeout, global, absolute, want int
	}{{2, 2000, 1000, 10000, 1000}, {0.001, 2500, 1000, 10000, 10000}} {
		s = Suggest(Cost{MSPerField: tc.ms}, tc.timeout, tc.global, tc.absolute, Evidence{})
		if s.Cap != tc.want {
			t.Fatal(s)
		}
	}
}
