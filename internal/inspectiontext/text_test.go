package inspectiontext

import (
	"strings"
	"testing"
)

func TestReasonGuidance(t *testing.T) {
	for _, c := range []struct{ reason, content, action, want string }{{"body", "upload", "allowed_partial", "Expected for uploads"}, {"body", "structured", "allowed_partial", "Raise the host body limit"}, {"body_fields", "structured", "allowed_partial", "4800 body fields, first 1000 checked"}, {"time", "", "fail_open", "Passed unchecked, because this host lets requests through when the WAF fails (fail-open)"}, {"capacity", "", "fail_closed", "nothing reached the app"}} {
		got := LimitExplanation(c.reason, c.action, c.content, 4800, 1000, 2170, 330, 2500)
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: %s", c.reason, got)
		}
		if c.reason == "time" && (!strings.Contains(got, "2.2 s") || !strings.Contains(got, "2.5 s")) {
			t.Error(got)
		}
	}
}
