package events

import (
	"testing"

	"zoraxy-waf-plugin/internal/engine"
)

// Blocked is not attacked: the overview, the rankings and the report sort the
// same way.
func TestMeaningOfBlockedRequests(t *testing.T) {
	sqli := []engine.Match{{RuleID: 942100}}
	for name, c := range map[string]struct {
		ev   Event
		want string
	}{
		"attack from outside":         {Event{Action: ActionBlocked, ClientIP: "198.51.100.7", ClientIPChecked: true, Matches: sqli}, MeansAttack},
		"recorded only":               {Event{Action: ActionWouldBlock, ClientIP: "198.51.100.7", ClientIPChecked: true, Matches: sqli}, MeansAttack},
		"own app trips a rule":        {Event{Action: ActionBlocked, ClientIP: "192.168.1.8", ClientIPChecked: true, Matches: sqli}, MeansOwn},
		"claims a local address":      {Event{Action: ActionBlocked, ClientIP: "192.168.1.8", ClientIPClaimed: "198.51.100.7", ClientIPChecked: true, Matches: sqli}, MeansAttack},
		"old event, address unproven": {Event{Action: ActionBlocked, ClientIP: "192.168.1.8", Matches: sqli}, MeansAttack},
		"upload too large":            {Event{Action: ActionBlocked, Status: 413, InspectionLimit: "body", ClientIP: "198.51.100.7", ClientIPChecked: true}, MeansLimit},
		"client paused":               {Event{Action: ActionBlocked, Status: 408, InspectionLimit: "body_wait", ClientIP: "192.168.1.8", ClientIPChecked: true}, MeansLimit},
		"attack in a large upload":    {Event{Action: ActionBlocked, Status: 403, InspectionLimit: "body", ClientIP: "198.51.100.7", ClientIPChecked: true, Matches: sqli}, MeansAttack},
		"passed":                      {Event{Action: ActionOversize, InspectionLimit: "body"}, ""},
		"error":                       {Event{Action: ActionError}, ""},
	} {
		if got := c.ev.Meaning(); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		for _, m := range []string{MeansAttack, MeansOwn, MeansLimit} {
			// Requests that were neither blocked nor recorded stay listed: the
			// filter splits up the attacks, it does not hide errors.
			if got := (Filter{Meaning: m}).Matches(c.ev); got != (c.want == "" || c.want == m) {
				t.Errorf("%s: filter %q lists it: %v", name, m, got)
			}
		}
	}
}
