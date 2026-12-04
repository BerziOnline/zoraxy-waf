package events

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLegacyFailure(t *testing.T) {
	for _, action := range []string{"fail_open", "fail_closed", ""} {
		var e Event
		if err := json.Unmarshal([]byte(`{"action":"error","inspection_limit":"time","limit_action":"`+action+`"}`), &e); err != nil {
			t.Fatal(err)
		}
		got := e.LimitExplanation()
		if !strings.HasPrefix(got, "The check did not finish; the older plugin version did not record why.") || strings.Contains(got, "CPU") || strings.Contains(got, "never started") {
			t.Fatal(got)
		}
	}
}
