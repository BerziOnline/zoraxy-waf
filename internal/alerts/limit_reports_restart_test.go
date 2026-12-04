package alerts

import (
	"path/filepath"
	"testing"
	"time"
)

func TestLimitReportsRestartEmptyIPSet(t *testing.T) {
	n, now, _ := limitFixture(t)
	file := filepath.Join(t.TempDir(), "state.json")
	n.Remember(file)
	e := limitEvent("/bulk")
	e.ClientIP = ""
	n.RecordLimit(e)
	n.RecordLimit(e)
	if err := n.FlushLimitReports(); err != nil {
		t.Fatal(err)
	}
	restored := New("fixture", func() time.Time { return *now })
	restored.Remember(file)
	restored.settings = n.settings
	// An empty IP set is omitted from JSON. A later valid IP must not panic.
	restored.RecordLimit(limitEvent("/bulk"))
	if got := restored.LimitReportStats(); got.Recorded != 3 || got.Pending != 3 {
		t.Fatalf("restart accounting: %+v", got)
	}
	for _, b := range restored.queue.Limits.Keys {
		if b.Rest.DistinctIPs != 1 {
			t.Fatalf("IP not counted after reload: %+v", b.Rest)
		}
	}
}
