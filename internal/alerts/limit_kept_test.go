package alerts

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A request the admin decided to keep blocked needs no further notice, also
// not the summary that was already collected when the decision was made.
func TestKeptRequestsSendNoLimitNotice(t *testing.T) {
	n, now, got := limitFixture(t)
	kept := false
	tick := func() {
		n.Tick(context.Background(), Probe{EngineOK: true, KeptLimit: func(r LimitRow) bool { return kept && r.Path == "/decided" }})
	}
	n.RecordLimit(limitEvent("/decided"))
	n.RecordLimit(limitEvent("/open"))
	tick()
	if reported(*got) != 2 {
		t.Fatalf("first notices: %+v", *got)
	}
	n.RecordLimit(limitEvent("/decided"))
	n.RecordLimit(limitEvent("/open"))
	kept = true
	*now = now.Add(15 * time.Minute)
	tick()
	if reported(*got) != 3 {
		t.Fatalf("the decided request must be silent, the other one not: %+v", *got)
	}
	n.RecordLimit(limitEvent("/decided")) // the same request again
	tick()
	if reported(*got) != 3 {
		t.Fatalf("a first notice after the decision: %+v", *got)
	}
	if s := n.LimitReportStats(); s.Pending != 0 || !validLimitState(n.queue.Limits) {
		t.Fatalf("the journal must stay readable: %+v", s)
	}
	kept = false // asked again
	*now = now.Add(15 * time.Minute)
	tick()
	n.RecordLimit(limitEvent("/decided"))
	tick()
	if reported(*got) != 4 {
		t.Fatalf("undone decision: %+v", *got)
	}
}

func TestKeptRequestsSendNoSingleNotice(t *testing.T) {
	n, _, got := limitFixture(t)
	n.settings.LimitBlockDelivery = "every_block"
	n.RecordLimit(limitEvent("/decided"))
	n.RecordLimit(limitEvent("/open"))
	n.Tick(context.Background(), Probe{EngineOK: true, KeptLimit: func(r LimitRow) bool { return r.Path == "/decided" }})
	if reported(*got) != 1 || !validLimitState(n.queue.Limits) {
		t.Fatalf("%+v", *got)
	}
}

// The decision needs the event of every request; the message must not list them.
func TestLimitRowRemembersItsEvents(t *testing.T) {
	n, _, got := limitFixture(t)
	var seen []LimitRow
	for i := range 3 {
		e := limitEvent("/a")
		e.EventID = strings.Repeat("0", 31) + string(rune('1'+i))
		n.RecordLimit(e)
	}
	n.RecordLimit(limitEvent("/a")) // coalesced: no stored event
	n.Tick(context.Background(), Probe{EngineOK: true, KeptLimit: func(r LimitRow) bool { seen = append(seen, r); return false }})
	if len(seen) != 2 || len(seen[0].Events) != 1 || seen[1].Count != 3 || len(seen[1].Events) != 2 {
		t.Fatalf("%+v", seen)
	}
	if len(*got) != 1 || (*got)[0].LimitReport.Rows[0].Events != nil {
		t.Fatalf("%+v", *got)
	}
	big := &limitReportState{Recorded: 1, Keys: map[string]*limitBucket{"k": {First: &LimitRow{Count: 1, Events: make([]string, maxLimitEvents+1)}}}}
	if validLimitState(big) {
		t.Error("unbounded journal accepted")
	}
}
