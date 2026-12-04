package admin

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/service"
)

// Fixed synthetic retained history. Measure the real events-list handler and
// response encoding, not an isolated map lookup. Identical before/after input.
func BenchmarkBudgetEvents10000(b *testing.B) {
	dir := b.TempDir()
	c := config.Default()
	c.Mode = config.ModeBlock
	c.Learning.ActivatedAt = time.Now()
	c.Events.RingSize = 10000
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		b.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		b.Fatal(err)
	}
	enc := json.NewEncoder(f)
	now := time.Now()
	for i := 0; i < 10000; i++ {
		if err := enc.Encode(events.Event{ID: fmt.Sprint(i), Time: now.Add(time.Duration(i) * time.Millisecond), Host: "reports.example", Method: "POST", Path: fmt.Sprintf("/api/ingest/%d", i), ContentClass: "structured", InspectionLimit: "fields", Partial: "fields", BodyFields: 1411, FieldLimit: 1000, BodyLimitBytes: 65536, LimitAction: "allowed_partial", Action: "oversize"}); err != nil {
			b.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	s, err := service.New(service.Options{DataDir: dir, MaintenanceEvery: -1, SetGCPercent: func(int) int { return 100 }})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(s.Close)
	s.History().RecordFieldCost(1000, 340)
	h := Handler(s)
	for i := 0; i < 2; i++ {
		w := call(h, "GET", "/ui/api/events?limit=200", "", "trusted", "")
		if w.Code != 200 {
			b.Fatal(w.Code)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := call(h, "GET", "/ui/api/events?limit=200", "", "trusted", "")
		if w.Code != 200 {
			b.Fatal(w.Code)
		}
	}
}
