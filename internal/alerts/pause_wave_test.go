package alerts

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func pause(ip string) LimitEvent {
	return LimitEvent{Host: "chat.example", Method: "POST", Path: "/api/v4/client_perf", Reason: "body_wait", Action: "blocked", ClientIP: ip, ContentClass: "structured", Policy: "reject"}
}

// One client that stops sending mid-request is a slow or broken connection:
// the request stays blocked, the admin has nothing to do, so no notice.
func TestSinglePauseSendsNoNotice(t *testing.T) {
	n, now, got := limitFixture(t)
	for i := 0; i < 3; i++ {
		n.RecordLimit(pause("192.0.2.7"))
		limitTick(n)
		*now = now.Add(36 * time.Minute)
	}
	limitTick(n)
	if len(*got) != 0 {
		t.Fatalf("a lone client pause must not notify: %+v", *got)
	}
	if st := n.LimitReportStats(); st.Pending != 0 {
		t.Fatalf("silent pauses must not stay pending: %+v", st)
	}
}

// Many different clients pausing on one host within a few minutes is no
// longer a bad connection: one warning that names the sources.
func TestPauseWaveWarnsOnce(t *testing.T) {
	n, now, got := limitFixture(t)
	for i := 1; i <= 5; i++ {
		n.RecordLimit(pause(fmt.Sprintf("192.0.2.%d", i)))
		*now = now.Add(50 * time.Second)
	}
	limitTick(n)
	if len(*got) != 1 {
		t.Fatalf("five clients in five minutes: want one warning, got %+v", *got)
	}
	a := (*got)[0]
	if a.Severity != "warning" || a.Title != "Many clients stopped sending mid-request" {
		t.Fatalf("severity/title: %q %q", a.Severity, a.Title)
	}
	for _, want := range []string{"`chat.example`", "stopped sending the body before any of it arrived", "5 requests", "from 5 client IPs: `192.0.2.1`, `192.0.2.2`, `192.0.2.3` and 2 more", "slow-request attack", "stay blocked"} {
		if !strings.Contains(a.Message, want) {
			t.Errorf("want %q in %s", want, a.Message)
		}
	}
	// The wave goes on: no second warning within the cooldown.
	for i := 6; i <= 12; i++ {
		n.RecordLimit(pause(fmt.Sprintf("192.0.2.%d", i)))
	}
	limitTick(n)
	if len(*got) != 1 {
		t.Fatalf("cooldown: %d warnings", len(*got))
	}
	if st := n.LimitReportStats(); st.Pending != 0 {
		t.Fatalf("pending after the warning: %+v", st)
	}
}

// Five clients spread over half an hour are five bad connections, not a wave.
func TestPausesSpreadOutStayQuiet(t *testing.T) {
	n, now, got := limitFixture(t)
	for i := 1; i <= 6; i++ {
		n.RecordLimit(pause(fmt.Sprintf("192.0.2.%d", i)))
		*now = now.Add(2 * time.Minute)
		limitTick(n)
	}
	if len(*got) != 0 {
		t.Fatalf("spread-out pauses must stay quiet: %+v", *got)
	}
}

// An admin who asked for a message on every block still gets pauses too.
func TestEveryBlockStillReportsPauses(t *testing.T) {
	n, _, got := limitFixture(t)
	n.settings.LimitBlockDelivery = "every_block"
	n.RecordLimit(pause("192.0.2.7"))
	limitTick(n)
	if len(*got) != 1 || !strings.Contains((*got)[0].Message, "`192.0.2.7`") {
		t.Fatalf("every_block: %+v", *got)
	}
}
