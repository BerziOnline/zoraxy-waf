package alerts

import (
	"strings"
	"testing"
	"time"
)

func TestNoticeUnknownIPsAndEmptyExplanation(t *testing.T) {
	for _, count := range []uint64{1, 2} {
		a := reportAlert("passed", []LimitRow{{Host: "shop.example", Method: "GET", Path: "/", Count: count, IPsIncomplete: true}}, 0, time.Time{}, time.Time{})
		if !strings.Contains(a.Message, "client IPs not recorded") || strings.Contains(a.Message, ":  ·") || strings.Contains(a.Message, ": ·") {
			t.Errorf("notice: %s", a.Message)
		}
	}
	a := reportAlert("passed", []LimitRow{{Host: "shop.example", Method: "GET", Path: "/", Count: 1, DistinctIPs: 1}}, 1, time.Time{}, time.Time{})
	if !strings.Contains(a.Message, "1 distinct client IP.") || !strings.Contains(a.Message, "Other paths: 1 request (") {
		t.Errorf("singular: %s", a.Message)
	}
}
