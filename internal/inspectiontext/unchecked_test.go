package inspectiontext

import (
	"strings"
	"testing"
)

func TestUnchecked(t *testing.T) {
	for _, reason := range []string{"body", "fields", "body_fields", "url_fields", "json_depth", "json_memory", "missing_body"} {
		for _, content := range []string{"upload", "structured"} {
			got := LimitExplanation(reason, "fail_open", content, 4800, 1000, 0, 0, 0)
			if strings.Contains(got, "first 1000 checked") || strings.Contains(got, "part checked") || strings.Contains(got, "was checked") || !strings.Contains(strings.ToLower(got), "not checked") {
				t.Errorf("%s/%s: %s", reason, content, got)
			}
		}
	}
}
func TestMissingMeasurements(t *testing.T) {
	for _, n := range []int{0, -1} {
		for _, reason := range []string{"fields", "body_fields", "url_fields", "time", "capacity"} {
			got := LimitExplanation(reason, "allowed_partial", "", n, n, float64(n), float64(n), 2500)
			for _, bad := range []string{"0 body fields", "0 URL fields", "first 0", "limit 0", "at least 0", "waited 0", "checked 0", "-1"} {
				if strings.Contains(got, bad) {
					t.Errorf("%s: %s", bad, got)
				}
			}
		}
	}
}
func TestUnknownBusyOutcome(t *testing.T) {
	for _, reason := range []string{"time", "capacity"} {
		for _, action := range []string{"", "unknown"} {
			got := LimitExplanation(reason, action, "", 0, 0, 0, 0, 0)
			if strings.Contains(got, "Passed") || strings.Contains(got, "partial inspection") || !strings.Contains(got, "outcome unknown") {
				t.Error(got)
			}
		}
	}
}
func TestBusyState(t *testing.T) {
	got := LimitExplanation("time", "fail_open", "", 0, 0, 2000, 500, 2500)
	if !strings.Contains(got, "checked for 0.5 s and hit the 2.5 s limit") || strings.Contains(got, "checked 500") {
		t.Error(got)
	}
	got = LimitExplanation("capacity", "fail_closed", "", 0, 0, 0, 0, 0)
	if !strings.Contains(got, "the check never started") || !strings.HasSuffix(got, "If this repeats: give the WAF more CPU.") {
		t.Error(got)
	}
}
