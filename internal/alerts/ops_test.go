package alerts

import (
	"strings"
	"testing"
	"time"
)

func TestOpsReasonText(t *testing.T) {
	for _, reason := range []string{"body_fields", "body", "time", "capacity"} {
		a := reportAlert("partial", []LimitRow{{Reason: reason, Action: "fail_open", Count: 1, Counted: 4800, Limit: 1000}}, 0, time.Now(), time.Now())
		if strings.Contains(a.Message, "If legitimate") || strings.Contains(a.Message, "resource measurement unavailable") {
			t.Fatalf("generic advice for %s: %s", reason, a.Message)
		}
	}
}
