package tally

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// How large tally.json gets after 32 days of broad attacks: 7 hosts, 15
// attack types, 60 countries, 3000 distinct IPs a day. Logged, not asserted.
func TestTallyFileSizeUnderBroadAttacks(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	dir := t.TempDir()
	loc := time.UTC
	s := New(dir, loc)
	start := time.Now().In(loc).AddDate(0, 0, -31)
	for d := 0; d < 32; d++ {
		for i := 0; i < 3000; i++ {
			at := start.AddDate(0, 0, d).Add(time.Duration(i) * time.Second)
			ip := fmt.Sprintf("198.%d.%d.%d", d%200, i/250, i%250)
			s.Add(Attack{Time: at, IP: ip, Country: fmt.Sprintf("C%c", 'A'+rune(i%26)) + fmt.Sprint(i%3), Host: fmt.Sprintf("h%d.example", i%7), Category: fmt.Sprintf("cat %d", i%15), RuleID: fmt.Sprint(942100 + i%40), RuleText: "rule text of moderate length here"})
		}
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	var total int64
	names, _ := filepath.Glob(filepath.Join(dir, "tally", "*.json"))
	for _, n := range names {
		st, _ := os.Stat(n)
		total += st.Size()
	}
	// A minute of new attacks touches today only.
	s.Add(Attack{Time: time.Now(), IP: "203.0.113.1", Host: "h1.example", Category: "cat 1"})
	t0 := time.Now()
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d day files, %d KiB in total; a flush after new attacks today takes %v", len(names), total/1024, time.Since(t0))
}
