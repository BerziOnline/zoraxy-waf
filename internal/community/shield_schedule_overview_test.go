package community

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestOverviewUsesRealServerSchedule(t *testing.T) {
	q, _, _ := queueTest(t, nil)
	clock := time.Date(2026, 11, 18, 21, 0, 0, 0, time.UTC)
	q.now = func() time.Time { return clock }
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	candidates := []ShieldCandidate{}
	for i := 0; i < 35; i++ {
		p := sample()
		p.ProfileVersion = i
		candidates = append(candidates, ShieldCandidate{ID: fmt.Sprintf("%02d", i), Proposal: p})
	}
	if err := q.Reconcile(candidates); err != nil {
		t.Fatal(err)
	}
	assertSchedule := func(index int, want string) {
		t.Helper()
		e := shieldEntries(q)[index]
		b, _ := json.Marshal(e)
		var fields map[string]any
		_ = json.Unmarshal(b, &fields)
		if fields["schedule"] != want {
			t.Errorf("entry %d schedule %v; want %s", index, fields["schedule"], want)
		}
	}
	assertSchedule(0, "tomorrow night (02:00–04:00)")
	clock = clock.Add(15 * time.Hour)
	assertSchedule(0, "tonight (02:00–04:00)")
	assertSchedule(34, "tomorrow night (02:00–04:00)")
	entries := shieldEntries(q)
	if entries[34].Next <= entries[0].Next {
		t.Error("budget remainder has no actual later schedule")
	}
}
