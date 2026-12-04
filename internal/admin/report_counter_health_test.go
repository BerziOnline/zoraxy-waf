package admin

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReportCounterTimestampUsesReportZone(t *testing.T) {
	s, _ := setup(t)
	s.History().Record("allowed")
	loc := time.FixedZone("fixture", 2*60*60)
	r := buildReport(s, "7d", s.Now(), loc)
	_, gotOffset := r.CountsSince.Zone()
	_, wantOffset := s.Now().In(loc).Zone()
	if r.CountsSince.IsZero() || gotOffset != wantOffset {
		t.Fatalf("counter timestamp not in report timezone: %v", r.CountsSince)
	}
}

func TestReportSuppressesComparisonAfterHistoryWriteFailure(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	old := now.AddDate(0, 0, -21).Truncate(time.Hour).Unix()
	path := filepath.Join(dir, "history.json")
	if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"version":1,"hours":[{"t":%d,"allowed":1}]}`, old)), 0600); err != nil {
		t.Fatal(err)
	}
	s, _ := start(t, dir)
	if r := buildReport(s, "weekly", now, time.UTC); r.Prev == nil {
		t.Fatal("fixture must initially have a comparison")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	s.History().Record("allowed")
	if err := s.History().Flush(); err == nil {
		t.Fatal("fixture must simulate an actual write failure")
	}
	r := buildReport(s, "weekly", now, time.UTC)
	if !r.CountsIncomplete || r.Prev != nil {
		t.Fatalf("invalid comparison during storage failure: incomplete=%t prev=%v", r.CountsIncomplete, r.Prev)
	}
	if strings.Contains(r.markdown(), "Recorded since") {
		t.Fatal("storage failure is not a late recording start")
	}
	var html bytes.Buffer
	if err := reportPage.Execute(&html, r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html.String(), "Recorded since") {
		t.Fatal("HTML confuses storage error with late recording")
	}
}
