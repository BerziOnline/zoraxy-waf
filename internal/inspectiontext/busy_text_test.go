package inspectiontext

import (
	"strings"
	"testing"
)

func TestBusyPlainText(t *testing.T) {
	for _, c := range []struct{ reason, action, want string }{
		{"time", "fail_open", "WAF busy: waited 2.0 s for its turn, then checked for 0.5 s and hit the 2.5 s limit. Passed unchecked, because this host lets requests through when the WAF fails (fail-open)."},
		{"capacity", "fail_closed", "WAF busy: waited 2.0 s for its turn, then the check never started; too many requests were already waiting. Rejected, because this host blocks when the WAF fails; nothing reached the app."},
	} {
		got := LimitExplanation(c.reason, c.action, "", 0, 0, 2000, 500, 2500)
		want := c.want + "\nIf this repeats: give the WAF more CPU."
		if c.action == "fail_open" {
			want = c.want + "\nIf this repeats: give the WAF more CPU, or let this host block when the WAF fails."
		}
		if got != want {
			t.Errorf("got %q; want %q", got, want)
		}
		if strings.Contains(got, "exceeded") {
			t.Error("equal limit is not exceeded")
		}
	}
}
