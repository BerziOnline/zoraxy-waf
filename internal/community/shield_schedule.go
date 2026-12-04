package community

import (
	"sort"
	"time"
)

// One ordering for forecasts and sends: original due time, then stable ID.
func shieldOrder(entries []QueueEntry, receipts map[string]int64) []int {
	indices := []int{}
	for i, e := range entries {
		if e.State == "pending" && !e.Excluded && e.Reason == "" && receipts[e.Fingerprint] == 0 && (e.Fingerprint == "" || e.LastSent != e.Fingerprint) {
			indices = append(indices, i)
		}
	}
	sort.Slice(indices, func(i, j int) bool {
		a, b := entries[indices[i]], entries[indices[j]]
		if a.Next != b.Next {
			return a.Next < b.Next
		}
		return a.ExceptionID < b.ExceptionID
	})
	return indices
}

func sameShieldDate(a, b time.Time) bool { return a.Year() == b.Year() && a.YearDay() == b.YearDay() }
func shieldScheduleLabel(now, at time.Time) string {
	base := shieldWindowStart(now, 0)
	if now.Hour() >= 4 {
		base = shieldWindowStart(now, 1)
	}
	label := at.Format("Monday, 2 Jan")
	if sameShieldDate(base, at) {
		label = "tonight"
	} else if sameShieldDate(base.AddDate(0, 0, 1), at) {
		label = "tomorrow night"
	}
	return label + " (02:00–04:00)"
}

// q.mu held. This is a read-only forecast from the same window, jitter and UTC
// budget as the sender. A later-night label must carry a genuinely later time.
func (q *Queue) projectShieldSchedule(entries []QueueEntry) {
	state := &q.shield.state
	now := q.now()
	used := map[string]int{state.UTCDay: state.DayAttempts}
	due := func(e QueueEntry) int64 {
		at := e.Next
		for _, minimum := range []int64{now.Unix(), state.NotBefore, state.PauseUntil, state.LastAttempt + 10} {
			if at < minimum {
				at = minimum
			}
		}
		return at
	}
	indices := shieldOrder(entries, state.Receipts)
	cursor := now.Unix()
	fingerprints := map[string]int64{}
	for _, index := range indices {
		e := &entries[index]
		if at, exists := fingerprints[e.Fingerprint]; exists {
			e.Next = at
			e.Schedule = shieldScheduleLabel(now, time.Unix(at, 0).In(now.Location()))
			continue
		}
		next := due(*e)
		if next < cursor {
			next = cursor
		}
		for {
			at := time.Unix(q.schedule(time.Unix(next, 0).In(now.Location())), 0).In(now.Location())
			day := at.UTC().Format("2006-01-02")
			if used[day] < 30 {
				e.Next = at.Unix()
				e.Schedule = shieldScheduleLabel(now, at)
				used[day]++
				cursor = e.Next + 10
				fingerprints[e.Fingerprint] = e.Next
				break
			}
			utc := at.UTC()
			next = time.Date(utc.Year(), utc.Month(), utc.Day()+1, 0, 0, 0, 0, time.UTC).Unix()
		}
	}
}
