package config

import (
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/alerts"
)

// Receivers carry secrets (a webhook URL is a key, plus the token): the
// history names them only, also for entries written before this rule.
func TestHistoryNeverShowsReceiverSecrets(t *testing.T) {
	dir := t.TempDir()
	a, b := Default(), Default()
	b.Alerts.Sinks = []alerts.Sink{{ID: "c1", Name: "chat", Format: "text", URL: "https://chat.example/hooks/SECRETKEY", Token: "SECRETTOKEN"}}
	old := []Change{{Field: "alerts.sinks", From: "[]", To: `{"id":"c1","name":"chat","format":"text","url":"https://chat.example/hooks/SECRETKEY","token":"SECRETTOKEN"}`}}
	if err := AppendHistory(dir, HistoryEntry{Time: time.Unix(100, 0).UTC(), Revision: 1, Changes: old, Snapshot: b}); err != nil {
		t.Fatal(err)
	}
	if err := AppendHistory(dir, HistoryEntry{Time: time.Unix(200, 0).UTC(), Revision: 2, Changes: Diff(b, a), Snapshot: a}); err != nil {
		t.Fatal(err)
	}
	list, err := History(dir, 0)
	if err != nil || len(list) != 2 {
		t.Fatalf("history: %v %+v", err, list)
	}
	for _, e := range list {
		for _, c := range e.Changes {
			if s := c.From + c.To; strings.Contains(s, "SECRET") {
				t.Fatalf("receiver secret in the history: %+v", c)
			}
		}
	}
	if c := list[1].Changes[0]; c.Field != "alerts.sinks" || c.To != "chat" {
		t.Fatalf("an older entry names the receiver: %+v", c)
	}
	if c := list[0].Changes[0]; c.From != "chat" || c.To != "" {
		t.Fatalf("a removed receiver is named: %+v", c)
	}
}
