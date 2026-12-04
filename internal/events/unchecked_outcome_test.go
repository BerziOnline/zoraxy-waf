package events

import (
	"strings"
	"testing"
)

func TestUncheckedOutcome(t *testing.T) {
	for _, action := range []string{"fail_open", "fail_closed", "blocked", ""} {
		t.Run(action, func(t *testing.T) {
			ev := Event{Action: ActionError, Status: 503, Coverage: "unknown", LimitAction: action}
			if got := passed(&ev); got != (action == "fail_open") {
				t.Errorf("passed = %v for %q", got, action)
			}
			want := "Not checked — outcome unknown."
			if action == "fail_open" {
				want = "Passed unchecked, because this host lets requests through when the WAF fails (fail-open)."
			}
			if action == "fail_closed" || action == "blocked" {
				want = "Rejected, because this host blocks when the WAF fails; nothing reached the app."
			}
			if got := ev.LimitExplanation(); got != "The check failed. "+want {
				t.Errorf("explanation = %q", got)
			}
			if !(Filter{Action: "error,partial"}).match(&ev) {
				t.Error("not fully inspected must include every engine failure, independent of outcome")
			}
			ev.InspectionLimit = "time"
			if !strings.Contains(ev.LimitExplanation(), want) {
				t.Errorf("busy outcome: %s", ev.LimitExplanation())
			}
		})
	}
}
