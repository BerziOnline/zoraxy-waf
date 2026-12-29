// Package history keeps hourly decision counters for 30 days so the UI can show
// today / 24 h / 7 d / 30 d with a reference instead of lifetime counters that
// reset on every plugin restart. Memory: at most 31*24 buckets.
package history

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	keepHours = 33 * 24 // a monthly report reaches back to the 1st of the last month
	fileName  = "history.json"
)

// Counts are decisions per bucket. Field order matches the JSON on disk.
type Counts struct {
	Allowed    uint64 `json:"allowed"`
	Blocked    uint64 `json:"blocked"`
	WouldBlock uint64 `json:"would_block"`
	Error      uint64 `json:"error"`
	Oversize   uint64 `json:"oversize"`
	// Partial: requests that reached their service partly inspected, whatever
	// the decision above (RecordPartial). An attribute of requests counted
	// above, not a decision of its own: not part of Total.
	Partial uint64 `json:"partial"`
	// Own and Limited are parts of Blocked + WouldBlock (events.Meaning): rule
	// hits from your own network, and requests only a limit stopped. Passed is
	// the share of each that was recorded, not blocked.
	Own           uint64 `json:"own,omitempty"`
	OwnPassed     uint64 `json:"own_passed,omitempty"`
	Limited       uint64 `json:"limited,omitempty"`
	LimitedPassed uint64 `json:"limited_passed,omitempty"`
}

func (c *Counts) add(o Counts) {
	c.Allowed += o.Allowed
	c.Blocked += o.Blocked
	c.WouldBlock += o.WouldBlock
	c.Error += o.Error
	c.Oversize += o.Oversize
	c.Partial += o.Partial
	c.Own += o.Own
	c.OwnPassed += o.OwnPassed
	c.Limited += o.Limited
	c.LimitedPassed += o.LimitedPassed
}

// NotFullyInspected: engine errors and overload (not inspected) plus requests
// that reached their service partly inspected.
func (c Counts) NotFullyInspected() uint64 { return c.Error + c.Partial }

// Flagged is every blocked or recorded request, whatever it means.
func (c Counts) Flagged() uint64 { return c.Blocked + c.WouldBlock }

// Hits are the flagged requests in which a rule found something.
func (c Counts) Hits() uint64 { return less(c.Flagged(), c.Limited) }

// Attacks are the hits from outside, regardless of mode.
func (c Counts) Attacks() uint64 { return less(c.Hits(), c.Own) }

// AttacksPassed is the share of Attacks that reached its service.
func (c Counts) AttacksPassed() uint64 { return less(c.WouldBlock, c.OwnPassed+c.LimitedPassed) }

func less(a, b uint64) uint64 {
	if b > a {
		return 0
	}
	return a - b
}

// Total is every inspected request in the bucket.
func (c Counts) Total() uint64 { return c.Allowed + c.Blocked + c.WouldBlock + c.Error + c.Oversize }

// Partial counts requests that reached their service only partly inspected:
// more fields than the engine reads, or a body longer than the inspected
// prefix (a JSON, form or XML body, or any other body such as a file upload).
type Partial struct {
	Fields uint64 `json:"fields,omitempty"`
	Body   uint64 `json:"body,omitempty"`
	Upload uint64 `json:"upload,omitempty"`
}

func (p *Partial) add(o Partial) {
	p.Fields += o.Fields
	p.Body += o.Body
	p.Upload += o.Upload
}

// HostPartial is the Partial of one host; Host "" collects the hosts beyond
// MaxPartialHosts of an hour.
type HostPartial struct {
	Host string `json:"host"`
	Partial
}

// MaxPartialHosts bounds the hosts counted per hour (host names come from
// requests).
const MaxPartialHosts = 64

type bucket struct {
	T int64 `json:"t"` // unix hour start
	Counts
	PartialHosts map[string]Partial `json:"partial_hosts,omitempty"`
}

type file struct {
	FieldCosts    []float64 `json:"field_costs,omitempty"`
	Version       int       `json:"version"`
	Hours         []bucket  `json:"hours"`
	RecoveredFile string    `json:"recovered_file,omitempty"`
	// Sorted: Own and Limited are recorded. Files of older versions lack it.
	Sorted bool `json:"sorted,omitempty"`
	// MixedUntil: hours before this unix time could not be sorted any more.
	MixedUntil int64 `json:"mixed_until,omitempty"`
}

// Point is one chart bar: the bucket start and its counts.
type Point struct {
	Time time.Time `json:"time"`
	Counts
}

// Summary is what the UI needs for anchors and charts.
type Summary struct {
	Today     Counts  `json:"today"`      // since local midnight
	Yesterday Counts  `json:"yesterday"`  // full previous local day
	H24       Counts  `json:"h24"`        // last 24 hours
	D7        Counts  `json:"d7"`         // last 7 days incl. today
	D30       Counts  `json:"d30"`        // last 30 days incl. today
	PrevH24   Counts  `json:"prev_h24"`   // the 24 hours before H24
	Hours     []Point `json:"hours"`      // 24 hourly bars, oldest first
	Days      []Point `json:"days"`       // 30 daily bars, oldest first
	Since     string  `json:"since"`      // first bucket on record, RFC3339, "" when empty
	DaysKnown int     `json:"days_known"` // complete local days on record before today, at most 30
	UsualDay  float64 `json:"usual_day"`  // attacks per day over the UsualDays complete days before today
	UsualDays int     `json:"usual_days"` // min(DaysKnown, 7); 0: no usual day yet
	// MixedUntil: up to this day the counts of attacks also hold the own
	// network and mere limits (an older version counted them); nil when none
	// of the days shown does.
	MixedUntil *time.Time `json:"mixed_until,omitempty"`
	UsualHits  float64    `json:"-"` // as UsualDay, with your own network (the attack alert counts it)
	// PartialH24: per host, requests of the last 24 hours that passed partly inspected.
	PartialH24    []HostPartial `json:"partial_h24"`
	StorageError  string        `json:"storage_error,omitempty"`
	RecoveredFile string        `json:"recovered_file,omitempty"`
}

// Store is safe for concurrent use.
type Store struct {
	fieldCosts    []float64
	flushMu       sync.Mutex
	mu            sync.Mutex
	path          string
	now           func() time.Time
	buckets       map[int64]*Counts
	partial       map[int64]map[string]*Partial
	dirty         bool
	loadErr       error // prevents any overwrite when existing history could not be read or preserved
	writeErr      error
	recoveredFile string
	unsorted      bool
	mixedUntil    int64
}

// New loads <dir>/history.json; a missing or unreadable file starts empty (the
// WAF must never refuse to start because of statistics).
func New(dir string, now func() time.Time) *Store {
	s := &Store{path: filepath.Join(dir, fileName), now: now, buckets: map[int64]*Counts{}, partial: map[int64]map[string]*Partial{}}
	if now == nil {
		s.now = time.Now
	}
	if b, err := os.ReadFile(s.path); err == nil {
		var f file
		if err := json.Unmarshal(b, &f); err != nil || f.Version != 1 {
			// Preserve bytes in a unique, synced file before allowing a fresh
			// history. Failed preservation leaves the original untouched and
			// disables writes for this Store, even if permissions later recover.
			s.recoveredFile, s.loadErr = preserveUnreadable(s.path, b)
			s.dirty = s.loadErr == nil // also flush on a quiet shutdown, before any request
		} else {
			for _, cost := range f.FieldCosts[max(0, len(f.FieldCosts)-50):] {
				if cost > 0 {
					s.fieldCosts = append(s.fieldCosts, cost)
				}
			}
			if f.RecoveredFile != "" {
				s.recoveredFile = filepath.Base(f.RecoveredFile)
			}
			s.unsorted, s.mixedUntil = !f.Sorted && len(f.Hours) > 0, f.MixedUntil
			for _, h := range f.Hours {
				c := h.Counts
				s.buckets[h.T] = &c
				for host, p := range h.PartialHosts {
					if s.partial[h.T] == nil {
						s.partial[h.T] = map[string]*Partial{}
					}
					kept := p
					s.partial[h.T][host] = &kept
				}
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		s.loadErr = fmt.Errorf("read existing history: %w", err)
	}
	s.prune(s.now())
	return s
}

func preserveUnreadable(path string, data []byte) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".unreadable-*")
	if err != nil {
		return "", fmt.Errorf("preserve existing history: %w", err)
	}
	name := f.Name()
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		var dir *os.File
		dir, err = os.Open(filepath.Dir(path))
		if err == nil {
			err = dir.Sync()
			_ = dir.Close()
		}
	}
	if err != nil {
		_ = os.Remove(name)
		return "", fmt.Errorf("preserve existing history: %w", err)
	}
	return filepath.Base(name), nil
}

func hour(t time.Time) int64 { return t.Unix() - t.Unix()%3600 }

// Record counts one decision (events.Action* names) in the current hour.
func (s *Store) Record(action string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recordLocked(action)
}

func (s *Store) recordLocked(action string) *Counts {
	now := s.now()
	h := hour(now)
	c := s.buckets[h]
	if c == nil {
		c = &Counts{}
		s.buckets[h] = c
		s.prune(now)
	}
	switch action {
	case "allowed":
		c.Allowed++
	case "blocked":
		c.Blocked++
	case "would_block":
		c.WouldBlock++
	case "error":
		c.Error++
	case "oversize":
		c.Oversize++
	default:
		return c
	}
	s.dirty = true
	return c
}

// RecordFlagged counts a blocked or recorded request and what it means
// (events.Meaning).
func (s *Store) RecordFlagged(action, meaning string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.recordLocked(action); action == "blocked" || action == "would_block" {
		c.sort(meaning, action == "would_block", 1)
	}
}

// sort never assigns more requests than the hour counted.
func (c *Counts) sort(meaning string, passed bool, n uint64) {
	free := less(c.Blocked, c.Own+c.Limited-c.OwnPassed-c.LimitedPassed)
	if passed {
		free = c.AttacksPassed()
	}
	n = min(n, free)
	total, through := &c.Own, &c.OwnPassed
	switch meaning {
	case "own":
	case "limit":
		total, through = &c.Limited, &c.LimitedPassed
	default:
		return
	}
	*total += n
	if passed {
		*through += n
	}
}

// Unsorted: the hours on record come from a version that did not keep Own and
// Limited apart.
func (s *Store) Unsorted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unsorted
}

// Flagged is a stored blocked or recorded request, for Sort.
type Flagged struct {
	Time    time.Time
	Meaning string
	Passed  bool
	Count   uint64
}

// Sort assigns the requests the event log still holds to the hours on record,
// once after the update. Hours it no longer holds completely keep counting
// the rest as attacks (Summary.MixedUntil).
func (s *Store) Sort(list []Flagged) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unsorted {
		return
	}
	held := map[int64]uint64{}
	for _, f := range list {
		h := hour(f.Time)
		held[h] += f.Count
		if c := s.buckets[h]; c != nil {
			c.sort(f.Meaning, f.Passed, f.Count)
		}
	}
	for h, c := range s.buckets {
		if held[h] < c.Flagged() {
			s.mixedUntil = max(s.mixedUntil, h+3600)
		}
	}
	s.unsorted, s.dirty = false, true
}

func (s *Store) prune(now time.Time) {
	limit := hour(now) - keepHours*3600
	for t := range s.buckets {
		if t < limit {
			delete(s.buckets, t)
			s.dirty = true
		}
	}
	for t := range s.partial {
		if t < limit {
			delete(s.partial, t)
			s.dirty = true
		}
	}
}

// RecordPartial counts one request of host that passed partly inspected;
// kind is "fields", "body" or "upload" (events.Partial*).
func (s *Store) RecordPartial(host, kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	h := hour(now)
	m := s.partial[h]
	if m == nil {
		m = map[string]*Partial{}
		s.partial[h] = m
		s.prune(now)
	}
	if kind != "fields" && kind != "body" && kind != "upload" {
		return
	}
	p := m[host]
	if p == nil {
		if len(m) >= MaxPartialHosts {
			host = ""
		}
		if p = m[host]; p == nil {
			p = &Partial{}
			m[host] = p
		}
	}
	switch kind {
	case "fields":
		p.Fields++
	case "body":
		p.Body++
	default: // "upload"
		p.Upload++
	}
	c := s.buckets[h]
	if c == nil {
		c = &Counts{}
		s.buckets[h] = c
	}
	c.Partial++
	s.dirty = true
}

func (s *Store) sumPartial(from, to time.Time) []HostPartial {
	a, b := hour(from), hour(to)
	by := map[string]*Partial{}
	for t, m := range s.partial {
		if t < a || t >= b {
			continue
		}
		for host, p := range m {
			if by[host] == nil {
				by[host] = &Partial{}
			}
			by[host].add(*p)
		}
	}
	out := []HostPartial{}
	for host, p := range by {
		if p.Fields+p.Body+p.Upload > 0 {
			out = append(out, HostPartial{Host: host, Partial: *p})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// PartialWindow lists, per host, the requests in [from, to) that passed
// partly inspected, sorted by host.
func (s *Store) PartialWindow(from, to time.Time) []HostPartial {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sumPartial(from, to)
}

// Flush writes the file when something changed. Atomic: temp file + rename.
func (s *Store) Flush() error {
	s.flushMu.Lock() // one flush at a time (the loop and Close)
	defer s.flushMu.Unlock()
	s.mu.Lock()
	if s.loadErr != nil {
		err := s.loadErr
		s.mu.Unlock()
		return err
	}
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	f := file{Version: 1, Sorted: !s.unsorted, MixedUntil: s.mixedUntil, RecoveredFile: s.recoveredFile, FieldCosts: append([]float64(nil), s.fieldCosts...)}
	hours := map[int64]*bucket{}
	for t, c := range s.buckets {
		hours[t] = &bucket{T: t, Counts: *c}
	}
	for t, m := range s.partial {
		b := hours[t]
		if b == nil {
			b = &bucket{T: t}
			hours[t] = b
		}
		b.PartialHosts = make(map[string]Partial, len(m))
		for host, p := range m {
			b.PartialHosts[host] = *p
		}
	}
	for _, b := range hours {
		f.Hours = append(f.Hours, *b)
	}
	s.dirty = false
	s.mu.Unlock()
	err := s.write(f)
	s.mu.Lock()
	s.writeErr = err
	if err != nil {
		s.dirty = true
	} // written with the next flush
	s.mu.Unlock()
	return err
}

func (s *Store) write(f file) error {
	sort.Slice(f.Hours, func(i, j int) bool { return f.Hours[i].T < f.Hours[j].T })
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	fh, err := os.CreateTemp(filepath.Dir(s.path), filepath.Base(s.path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := fh.Name()
	defer os.Remove(tmp)
	if _, err = fh.Write(b); err == nil {
		err = fh.Sync()
	}
	closeErr := fh.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp, s.path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Run flushes every interval until ctx is done, then once more.
func (s *Store) Run(done <-chan struct{}, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-done:
			s.Flush()
			return
		case <-t.C:
			s.Flush()
		}
	}
}

func (s *Store) sum(from, to time.Time) Counts {
	var c Counts
	a, b := hour(from), hour(to)
	for t, v := range s.buckets {
		if t >= a && t < b {
			c.add(*v)
		}
	}
	return c
}

// Window sums the hours in [from, to).
func (s *Store) Window(from, to time.Time) Counts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sum(from, to)
}

// Summary computes the windows in loc (the operator's local time for "today").
func (s *Store) Summary(loc *time.Location) Summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	if loc == nil {
		loc = time.Local
	}
	now := s.now().In(loc)
	next := now.Add(time.Hour) // include the running hour
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	out := Summary{
		Today:     s.sum(midnight, next),
		Yesterday: s.sum(midnight.AddDate(0, 0, -1), midnight),
		H24:       s.sum(now.Add(-23*time.Hour), next),
		D7:        s.sum(midnight.AddDate(0, 0, -6), next),
		D30:       s.sum(midnight.AddDate(0, 0, -29), next),
		PrevH24:   s.sum(now.Add(-47*time.Hour), now.Add(-23*time.Hour)),

		PartialH24:    s.sumPartial(now.Add(-23*time.Hour), next),
		RecoveredFile: s.recoveredFile,
	}
	if s.loadErr != nil {
		out.StorageError = "The existing history could not be read or preserved. Disk writes are stopped; fix access and restart the plugin."
	} else if s.writeErr != nil {
		out.StorageError = "History could not be saved. Check disk space and permissions; saving will be retried."
	}
	for i := 23; i >= 0; i-- {
		start := time.Unix(hour(now.Add(-time.Duration(i)*time.Hour)), 0).In(loc)
		out.Hours = append(out.Hours, Point{Time: start, Counts: s.sum(start, start.Add(time.Hour))})
	}
	for i := 29; i >= 0; i-- {
		start := midnight.AddDate(0, 0, -i)
		out.Days = append(out.Days, Point{Time: start, Counts: s.sum(start, start.AddDate(0, 0, 1))})
	}
	if t := time.Unix(s.mixedUntil-1, 0).In(loc); s.mixedUntil > 0 {
		if day := time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, loc); day.After(out.Days[0].Time) {
			out.MixedUntil = &day
		}
	}
	first := int64(0)
	for t := range s.buckets {
		if first == 0 || t < first {
			first = t
		}
	}
	if first > 0 {
		ft := time.Unix(first, 0).In(loc)
		out.Since = ft.Format(time.RFC3339)
		// Complete calendar days before today: the first day counts only
		// when it was on record from midnight. Counted by date, not by 24 h,
		// so a daylight-saving day is one day.
		start := time.Date(ft.Year(), ft.Month(), ft.Day(), 0, 0, 0, 0, loc)
		if ft.After(start) {
			start = start.AddDate(0, 0, 1)
		}
		for d := start; d.Before(midnight) && out.DaysKnown < 30; d = d.AddDate(0, 0, 1) {
			out.DaysKnown++
		}
	}
	// The usual day: the average of the complete days before today, at most 7.
	if out.UsualDays = min(out.DaysKnown, 7); out.UsualDays > 0 {
		usual := s.sum(midnight.AddDate(0, 0, -out.UsualDays), midnight)
		out.UsualDay, out.UsualHits = float64(usual.Attacks())/float64(out.UsualDays), float64(usual.Hits())/float64(out.UsualDays)
	}
	return out
}

// ErrNoData marks an empty store for callers that want to distinguish it.
var ErrNoData = errors.New("no history")
