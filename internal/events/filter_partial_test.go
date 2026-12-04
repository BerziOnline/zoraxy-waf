package events

import "testing"

func TestFilterPartial(t *testing.T) {
	f := Filter{Action: "error,partial"}
	for _, c := range []struct {
		ev   Event
		want bool
	}{
		{Event{Action: ActionError, Coverage: "full"}, true},
		{Event{Action: ActionWouldBlock, Coverage: "partial"}, true},              // learning, over the field limit
		{Event{Action: ActionWouldBlock, Coverage: "partial", Status: 400}, true}, // the status it would have answered
		{Event{Action: ActionOversize, Coverage: "partial"}, true},
		{Event{Action: ActionOversize, Coverage: "partial", Status: 413}, false}, // rejected: no gap reached the service
		{Event{Action: ActionBlocked, Coverage: "partial", Status: 400}, false},
		{Event{Action: ActionWouldBlock, Coverage: "full"}, false},
		{Event{Action: ActionAllowed, Coverage: "full"}, false},
	} {
		if got := f.match(&c.ev); got != c.want {
			t.Errorf("%s/%s: got %v", c.ev.Action, c.ev.Coverage, got)
		}
	}
	if (Filter{Action: "oversize"}).match(&Event{Action: ActionWouldBlock, Coverage: "partial"}) {
		t.Error("a plain action stays a plain action")
	}
}
