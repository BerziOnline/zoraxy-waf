package alerts

import (
	"strings"
	"testing"
	"time"
)

// Limit notices identify the clients, like the false-block and attack-wave
// notices: the admin who reads them runs the platform.
func TestLimitNoticeNamesItsSources(t *testing.T) {
	now := time.Now()
	row := func(ips ...string) LimitRow {
		var r LimitRow
		for _, ip := range ips {
			addLimitRow(&r, LimitEvent{Host: "chat.example", Method: "POST", Path: "/api", Reason: "body", Action: "blocked", ClientIP: ip}, now)
		}
		return r
	}
	for _, c := range []struct {
		ips  []string
		text string
	}{
		{[]string{"198.51.100.23"}, "from client IP `198.51.100.23`."},
		{[]string{"192.0.2.10", "192.0.2.9", "192.0.2.10"}, "from 2 client IPs: `192.0.2.9`, `192.0.2.10`."},
		{[]string{"192.0.2.5", "192.0.2.4", "192.0.2.3", "192.0.2.2", "192.0.2.1"}, "from 5 client IPs: `192.0.2.1`, `192.0.2.2`, `192.0.2.3` and 2 more."},
	} {
		a := reportAlert("blocked", []LimitRow{row(c.ips...)}, 0, now, now)
		if !strings.Contains(a.Message, c.text) {
			t.Errorf("want %q in %s", c.text, a.Message)
		}
		if got := a.LimitReport.Rows[0].Sources; len(got) == 0 || got[0] != strings.Split(strings.Split(c.text, "`")[1], "`")[0] {
			t.Errorf("sources %v for %v", got, c.ips)
		}
	}
}
