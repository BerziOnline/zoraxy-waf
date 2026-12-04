package events

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTimingPresence(t *testing.T) {
	for _, raw := range []string{`{"action":"error","inspection_limit":"capacity","wait_ms":0,"inspect_ms":0}`, `{"action":"error","inspection_limit":"capacity","wait_ms":0}`} {
		var e Event
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(e.LimitExplanation(), "older plugin") {
			t.Fatal("wait_ms presence is definitive", e.LimitExplanation())
		}
	}
}
