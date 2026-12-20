package alerts

import (
	"strings"
	"testing"
)

// An own-network client IP carries its host name in every message that
// names it; other IPs and hosts stay as they are.
func TestMessagesNameOwnNetworkClients(t *testing.T) {
	SetNames(func(ip string) string {
		if ip == "10.0.0.41" {
			return "desk.example"
		}
		return ""
	})
	t.Cleanup(func() { SetNames(nil) })
	b := FalseBlock{Key: "k1", Host: "chat.example", Method: "POST", Path: "/api/v4/posts", Rule: 932370, Count: 2, Local: true,
		Sources: []Top{{Key: "10.0.0.41", Count: 1}, {Key: "203.0.113.7", Count: 1}}}
	msg := falseBlockAlert(b).Message
	if !strings.Contains(msg, "`10.0.0.41` (`desk.example`) 1") || !strings.Contains(msg, "`203.0.113.7` 1") {
		t.Fatalf("false block: %s", msg)
	}
	if got := tops([]Top{{Key: "chat.example", Count: 3}}, true); got != "`chat.example` 3" {
		t.Fatalf("host named: %s", got)
	}
	SetNames(nil)
	if got := tops([]Top{{Key: "10.0.0.41", Count: 1}}, true); got != "`10.0.0.41` 1" {
		t.Fatalf("without names: %s", got)
	}
}
