package history

import (
	"testing"
	"time"
)

// The usual day averages complete days only: a partly recorded first day
// and today do not count, and a daylight-saving day is one day.
func TestUsualDayCountsCompleteDays(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	first := time.Date(2026, 10, 22, 15, 0, 0, 0, berlin) // afternoon: this day is incomplete
	now := first
	s := New(t.TempDir(), clock(&now))
	for d := 0; d < 12; d++ { // ten attacks a day, also across 25 Oct (25 h)
		now = first.AddDate(0, 0, d)
		for i := 0; i < 10; i++ {
			s.Record("blocked")
		}
	}
	now = time.Date(2026, 11, 2, 9, 0, 0, 0, berlin) // today: two more
	s.Record("blocked")
	s.Record("blocked")
	sum := s.Summary(berlin)
	if sum.DaysKnown != 10 { // 23 Oct .. 1 Nov
		t.Fatalf("complete days: %d", sum.DaysKnown)
	}
	if sum.UsualDays != 7 || sum.UsualDay != 10 {
		t.Fatalf("usual day: %.2f over %d days", sum.UsualDay, sum.UsualDays)
	}
	now = time.Date(2026, 10, 22, 20, 0, 0, 0, berlin)
	if sum := s.Summary(berlin); sum.DaysKnown != 0 || sum.UsualDays != 0 {
		t.Fatalf("on the first day nothing is usual yet: %+v", sum.DaysKnown)
	}
}
