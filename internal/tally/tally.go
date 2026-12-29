// Package tally keeps daily attack aggregates (source IP, target host, rule,
// attack type, country) for 32 days, so rankings and reports cover a real
// period instead of the newest events in memory.
//
// Size stays bounded under any attack: per day and dimension at most maxKeys
// entries. When a dimension is full, a new key replaces the smallest one and
// inherits its count (Space-Saving), so the heavy hitters stay correct.
// Attack types, hosts and countries also count distinct source IPs (as
// hashes, up to maxIPs per key and day), enough to tell one bot from broad
// scanning.
package tally

import (
	"cmp"
	"encoding/json"
	"errors"
	"hash/fnv"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"
)

const (
	keepDays = 32
	maxKeys  = 200
	maxIPs   = 256
	maxSet   = 8 // hosts and attack types remembered per IP
	fileName = "tally.json"
	version  = 1
)

// Attack is one attack from outside (events.MeansAttack), blocked or recorded.
type Attack struct {
	Time     time.Time
	IP       string
	Country  string // ISO 3166-1 alpha-2, "" when unknown
	Host     string
	Category string
	RuleID   string // first detection rule, "" when none
	RuleText string
}

// A full dimension gives its smallest entry up for a new key, which takes
// over its count (Space-Saving): Over is the part of Count that may belong
// to keys given up before, so the true count lies in [Count-Over, Count].
type keyStat struct {
	Count  uint64              `json:"n"`
	Over   uint64              `json:"o,omitempty"`
	Label  string              `json:"m,omitempty"`
	IPs    []uint32            `json:"i,omitempty"`
	Capped bool                `json:"c,omitempty"` // the IP sample overflowed
	set    map[uint32]struct{} // in memory; IPs on disk
}

type ipStat struct {
	Count   uint64   `json:"n"`
	Over    uint64   `json:"o,omitempty"`
	First   int64    `json:"f"`
	Last    int64    `json:"l"`
	Country string   `json:"c,omitempty"`
	Hosts   []string `json:"h,omitempty"`
	Cats    []string `json:"k,omitempty"`
}

type day struct {
	IPsFull   bool                `json:"ips_full,omitempty"` // an IP was given up: more IPs than listed
	IPs       map[string]*ipStat  `json:"ips"`
	Hosts     map[string]*keyStat `json:"hosts"`
	Rules     map[string]*keyStat `json:"rules"`
	Cats      map[string]*keyStat `json:"cats"`
	Countries map[string]*keyStat `json:"countries"`
	// Mixed: also holds your own network and mere limits. An older version
	// counted the day and the event log could no longer sort it.
	Mixed bool `json:"mixed,omitempty"`
}

func newDay() *day {
	return &day{IPs: map[string]*ipStat{}, Hosts: map[string]*keyStat{}, Rules: map[string]*keyStat{}, Cats: map[string]*keyStat{}, Countries: map[string]*keyStat{}}
}

type file struct {
	Version int             `json:"version"`
	Days    map[string]*day `json:"days"` // local date 2006-01-02
}

// Store is safe for concurrent use.
type Store struct {
	flushMu sync.Mutex // one flush at a time
	mu      sync.Mutex
	path    string // legacy single file, read once and removed
	dir     string // one file per day: <dir>/2006-01-02.json
	loc     *time.Location
	days    map[string]*day
	dirty   map[string]bool // days changed since the last flush
	legacy  bool            // tally.json still to be replaced by day files
	fresh   bool
	old     map[string]bool // days an older version counted, until Rebuild
}

// dayFile is one day on disk; only days that changed are written again.
type dayFile struct {
	Version int    `json:"version"`
	Day     string `json:"day"`
	Data    *day   `json:"data"`
	// Sorted: attacks from outside only. Older versions also counted the own
	// network and requests stopped by a limit.
	Sorted bool `json:"sorted,omitempty"`
}

// New loads the day files in <dir>/tally/ (and once the older single
// <dir>/tally.json). Nothing usable starts empty and Fresh reports true, so
// the caller can seed it from stored events.
func New(dir string, loc *time.Location) *Store {
	if loc == nil {
		loc = time.Local
	}
	s := &Store{path: filepath.Join(dir, fileName), dir: filepath.Join(dir, "tally"), loc: loc, days: map[string]*day{}, dirty: map[string]bool{}, fresh: true, old: map[string]bool{}}
	load := func(k string, d *day) {
		for _, m := range []map[string]*keyStat{d.Hosts, d.Rules, d.Cats, d.Countries} {
			for _, ks := range m {
				ks.set = make(map[uint32]struct{}, len(ks.IPs))
				for _, h := range ks.IPs {
					ks.set[h] = struct{}{}
				}
				ks.IPs = nil
			}
		}
		fill(d)
		s.days[k] = d
		s.fresh = false
	}
	if b, err := os.ReadFile(s.path); err == nil {
		var f file
		if json.Unmarshal(b, &f) == nil && f.Version == version && f.Days != nil {
			for k, d := range f.Days {
				if d != nil {
					load(k, d)
					s.old[k] = true
					s.dirty[k] = true // written as day files with the next flush
				}
			}
			s.legacy = true
		}
	}
	names, _ := filepath.Glob(filepath.Join(s.dir, "????-??-??.json"))
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			continue
		}
		var f dayFile
		if json.Unmarshal(b, &f) == nil && f.Version == version && f.Data != nil && f.Day+".json" == filepath.Base(n) {
			load(f.Day, f.Data) // a day file is newer than the legacy file
			delete(s.dirty, f.Day)
			if delete(s.old, f.Day); !f.Sorted {
				s.old[f.Day] = true
			}
		}
	}
	return s
}

// fill replaces maps a hand-edited file left out.
func fill(d *day) {
	if d.IPs == nil {
		d.IPs = map[string]*ipStat{}
	}
	for _, m := range []*map[string]*keyStat{&d.Hosts, &d.Rules, &d.Cats, &d.Countries} {
		if *m == nil {
			*m = map[string]*keyStat{}
		}
	}
}

// Fresh reports a store that started without a usable file.
func (s *Store) Fresh() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fresh
}

// Unsorted reports days an older version counted.
func (s *Store) Unsorted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.old) > 0
}

// Stored is a request an older version counted as an attack, from the event
// log; Outside tells whether it still counts.
type Stored struct {
	Attack
	Outside bool
}

// Rebuild counts the days of an older version again, once. A day the event
// log no longer holds completely stays as it is, marked as mixed.
func (s *Store) Rebuild(list []Stored) {
	s.mu.Lock()
	held := map[string]uint64{}
	for _, a := range list {
		held[s.dayKey(a.Time)]++
	}
	country, again := map[string]string{}, map[string]bool{}
	for k := range s.old {
		d := s.days[k]
		if d == nil {
			continue
		}
		s.dirty[k] = true // written with the mark
		var counted uint64
		for _, c := range d.Cats {
			counted += c.Count
		}
		if held[k] < counted {
			d.Mixed = true
			continue
		}
		again[k] = true
		for ip, st := range d.IPs {
			if st.Country != "" {
				country[ip] = st.Country // looked up after the event was stored
			}
		}
		s.days[k] = newDay()
	}
	s.old = map[string]bool{}
	s.mu.Unlock()
	for _, a := range list {
		if a.Outside && again[s.dayKey(a.Time)] {
			a.Country = cmp.Or(a.Country, country[a.IP])
			s.Add(a.Attack)
		}
	}
}

func (s *Store) dayKey(t time.Time) string { return t.In(s.loc).Format(time.DateOnly) }

func ipHash(ip string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(ip))
	return h.Sum32()
}

// Add counts one attack in the day it happened.
func (s *Store) Add(a Attack) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.dayKey(a.Time)
	d := s.days[k]
	if d == nil {
		d = newDay()
		s.days[k] = d
		s.prune(a.Time)
	}
	h, hasIP := ipHash(a.IP), a.IP != ""
	count(d.Hosts, a.Host, "", h, hasIP)
	count(d.Cats, a.Category, "", h, hasIP)
	count(d.Countries, a.Country, "", h, hasIP)
	count(d.Rules, a.RuleID, a.RuleText, h, false)
	if a.IP != "" {
		is := d.IPs[a.IP]
		if is == nil {
			is = &ipStat{First: a.Time.Unix()}
			if len(d.IPs) >= maxKeys {
				old := smallest(d.IPs, func(v *ipStat) uint64 { return v.Count })
				is.Count, is.Over = d.IPs[old].Count, d.IPs[old].Count
				delete(d.IPs, old)
				d.IPsFull = true
			}
			d.IPs[a.IP] = is
		}
		is.Count++
		is.Last = max(is.Last, a.Time.Unix())
		is.First = min(is.First, a.Time.Unix())
		if a.Country != "" {
			is.Country = a.Country
		}
		is.Hosts = addSet(is.Hosts, a.Host)
		is.Cats = addSet(is.Cats, a.Category)
	}
	s.dirty[k] = true
}

// AddCountry counts n attacks of ip on the day of at for a country that was
// not known yet when they were added.
func (s *Store) AddCountry(ip, country string, at time.Time, n uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.dayKey(at)
	d := s.days[k]
	if d == nil || country == "" {
		return
	}
	countN(d.Countries, country, "", ipHash(ip), ip != "", n)
	if is := d.IPs[ip]; is != nil && is.Country == "" {
		is.Country = country
	}
	s.dirty[k] = true
}

// smallest returns the key with the lowest count (ties: lowest key), the
// entry a full dimension gives up for a new key.
func smallest[V any](m map[string]V, count func(V) uint64) string {
	key, low := "", uint64(0)
	for k, v := range m {
		if c := count(v); key == "" || c < low || (c == low && k < key) {
			key, low = k, c
		}
	}
	return key
}

func count(m map[string]*keyStat, key, label string, ip uint32, hasIP bool) {
	countN(m, key, label, ip, hasIP, 1)
}

func countN(m map[string]*keyStat, key, label string, ip uint32, hasIP bool, n uint64) {
	if key == "" {
		return
	}
	ks := m[key]
	if ks == nil {
		ks = &keyStat{Label: label, set: map[uint32]struct{}{}}
		if len(m) >= maxKeys {
			old := smallest(m, func(v *keyStat) uint64 { return v.Count })
			ks.Count, ks.Over = m[old].Count, m[old].Count
			delete(m, old)
		}
		m[key] = ks
	}
	ks.Count += n
	if hasIP {
		if _, ok := ks.set[ip]; !ok {
			if len(ks.set) < maxIPs {
				ks.set[ip] = struct{}{}
			} else {
				ks.Capped = true
			}
		}
	}
}

func addSet(list []string, v string) []string {
	if v == "" || len(list) >= maxSet {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func (s *Store) prune(now time.Time) {
	limit := s.dayKey(now.AddDate(0, 0, -keepDays))
	for k := range s.days {
		if k < limit {
			delete(s.days, k)
			delete(s.old, k)
			s.dirty[k] = true // its file goes with the next flush
		}
	}
}

// Flush writes the days that changed, one file each (temp file + rename),
// and removes the files of days no longer kept. One flush at a time; the
// copy is taken under the lock, the JSON is built outside it. A day whose
// write failed stays marked for the next flush. Under broad attacks the
// whole store is several MiB; a minute's change is one day.
func (s *Store) Flush() error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	s.mu.Lock()
	if len(s.dirty) == 0 && !s.legacy {
		s.mu.Unlock()
		return nil
	}
	changed := s.dirty
	s.dirty = map[string]bool{}
	f := s.snapshotLocked(changed)
	legacy, old := s.legacy, maps.Clone(s.old)
	s.mu.Unlock()
	var failed []string
	var first error
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		failed, first = slices.Collect(maps.Keys(changed)), err
	} else {
		for k := range changed {
			var err error
			if d, kept := f.Days[k]; kept {
				err = s.writeDay(k, d, !old[k])
			} else if err = os.Remove(filepath.Join(s.dir, k+".json")); errors.Is(err, os.ErrNotExist) {
				err = nil
			}
			if err != nil {
				failed = append(failed, k)
				if first == nil {
					first = err
				}
			}
		}
	}
	s.mu.Lock()
	for _, k := range failed {
		s.dirty[k] = true
	}
	if legacy && len(failed) == 0 {
		os.Remove(s.path)
		s.legacy = false
	}
	s.mu.Unlock()
	return first
}

func (s *Store) writeDay(k string, d *day, sorted bool) error {
	for _, m := range []map[string]*keyStat{d.Hosts, d.Rules, d.Cats, d.Countries} {
		for _, ks := range m {
			sort.Slice(ks.IPs, func(i, j int) bool { return ks.IPs[i] < ks.IPs[j] })
		}
	}
	b, err := json.Marshal(dayFile{Version: version, Day: k, Data: d, Sorted: sorted})
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir, k+".json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// snapshotLocked copies the given days (all when only is nil) for JSON,
// with the IP sets as slices.
func (s *Store) snapshotLocked(only map[string]bool) file {
	f := file{Version: version, Days: make(map[string]*day, len(s.days))}
	for k, d := range s.days {
		if only != nil && !only[k] {
			continue
		}
		ips := make(map[string]*ipStat, len(d.IPs))
		for ip, st := range d.IPs {
			c := *st
			c.Hosts, c.Cats = slices.Clone(st.Hosts), slices.Clone(st.Cats)
			ips[ip] = &c
		}
		f.Days[k] = &day{IPsFull: d.IPsFull, IPs: ips, Hosts: listed(d.Hosts), Rules: listed(d.Rules), Cats: listed(d.Cats), Countries: listed(d.Countries), Mixed: d.Mixed}
	}
	return f
}

func listed(m map[string]*keyStat) map[string]*keyStat {
	out := make(map[string]*keyStat, len(m))
	for k, v := range m {
		c := *v
		c.set = nil
		c.IPs = make([]uint32, 0, len(v.set))
		for h := range v.set {
			c.IPs = append(c.IPs, h)
		}
		out[k] = &c
	}
	return out
}

// Run flushes every interval until done is closed, then once more.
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

// Row is one ranking entry over a period.
type Row struct {
	Key       string `json:"key"`
	Label     string `json:"label,omitempty"`
	Count     uint64 `json:"count"`
	Over      uint64 `json:"over,omitempty"`       // Count may be this much too high (see keyStat)
	IPs       int    `json:"ips"`                  // distinct source IPs; 0 for rules
	IPsCapped bool   `json:"ips_capped,omitempty"` // at least IPs, the sample was full
}

// IPRow is one source IP over a period.
type IPRow struct {
	IP         string    `json:"key"`
	Count      uint64    `json:"count"`
	Over       uint64    `json:"over,omitempty"`
	Country    string    `json:"country,omitempty"`
	Name       string    `json:"name,omitempty"` // host name of an own-network IP (filled for display)
	Hosts      []string  `json:"hosts"`
	Categories []string  `json:"categories"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
}

// Period is everything a ranking or report needs for [from, to).
type Period struct {
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	Since time.Time `json:"since,omitzero"` // first day on record; later than From = incomplete period
	// MixedUntil: up to this day the counts also hold your own network and
	// mere limits (see day.Mixed); nil when no day of the period does.
	MixedUntil  *time.Time `json:"mixed_until,omitempty"`
	Attacks     uint64     `json:"attacks"`
	DistinctIPs int        `json:"distinct_ips"`
	MoreIPs     bool       `json:"more_ips,omitempty"` // IPs were given up: at least DistinctIPs
	Hosts       []Row      `json:"hosts"`
	Rules       []Row      `json:"rules"`
	Categories  []Row      `json:"categories"`
	Countries   []Row      `json:"countries"`
	IPs         []IPRow    `json:"ips"`
}

// Period sums the days whose local date lies in [from, to) and returns the
// top n of each dimension (all attack types).
func (s *Store) Period(from, to time.Time, n int) Period {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, b := s.dayKey(from), s.dayKey(to.Add(-time.Nanosecond))
	out := Period{From: from, To: to}
	hosts, rules, cats, countries := merged{}, merged{}, merged{}, merged{}
	ips := map[string]*IPRow{}
	first := ""
	for k, d := range s.days {
		if first == "" || k < first {
			first = k
		}
		if k < a || k > b {
			continue
		}
		if d.Mixed {
			if t, err := time.ParseInLocation(time.DateOnly, k, s.loc); err == nil {
				if t = t.AddDate(0, 0, 1); out.MixedUntil == nil || t.After(*out.MixedUntil) {
					out.MixedUntil = &t
				}
			}
		}
		hosts.add(d.Hosts)
		rules.add(d.Rules)
		cats.add(d.Cats)
		countries.add(d.Countries)
		out.MoreIPs = out.MoreIPs || d.IPsFull
		for ip, st := range d.IPs {
			r := ips[ip]
			if r == nil {
				r = &IPRow{IP: ip, First: time.Unix(st.First, 0), Last: time.Unix(st.Last, 0), Hosts: []string{}, Categories: []string{}}
				ips[ip] = r
			}
			r.Count += st.Count
			r.Over += st.Over
			if t := time.Unix(st.First, 0); t.Before(r.First) {
				r.First = t
			}
			if t := time.Unix(st.Last, 0); t.After(r.Last) {
				r.Last = t
			}
			if st.Country != "" {
				r.Country = st.Country
			}
			for _, h := range st.Hosts {
				r.Hosts = addSet(r.Hosts, h)
			}
			for _, c := range st.Cats {
				r.Categories = addSet(r.Categories, c)
			}
		}
	}
	if first != "" {
		out.Since, _ = time.ParseInLocation(time.DateOnly, first, s.loc)
	}
	for _, r := range cats.rows() {
		out.Attacks += r.Count
	}
	out.DistinctIPs = len(ips)
	// Attack types stay complete (a few CRS families), so shares add up.
	out.Hosts, out.Rules, out.Categories, out.Countries = topRows(hosts.rows(), n), topRows(rules.rows(), n), topRows(cats.rows(), len(cats)), topRows(countries.rows(), n)
	list := make([]IPRow, 0, len(ips))
	for _, r := range ips {
		list = append(list, *r)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Count != list[j].Count {
			return list[i].Count > list[j].Count
		}
		return list[i].IP < list[j].IP
	})
	if len(list) > n {
		list = list[:n]
	}
	out.IPs = list
	return out
}

type mergedKey struct {
	count  uint64
	over   uint64
	label  string
	ips    map[uint32]struct{}
	capped bool
}

type merged map[string]*mergedKey

func (m merged) add(src map[string]*keyStat) {
	for k, v := range src {
		x := m[k]
		if x == nil {
			x = &mergedKey{ips: map[uint32]struct{}{}}
			m[k] = x
		}
		x.count += v.Count
		x.over += v.Over
		if x.label == "" {
			x.label = v.Label
		}
		x.capped = x.capped || v.Capped
		for h := range v.set {
			x.ips[h] = struct{}{}
		}
	}
}

func (m merged) rows() []Row {
	out := make([]Row, 0, len(m))
	for k, v := range m {
		out = append(out, Row{Key: k, Label: v.label, Count: v.count, Over: v.over, IPs: len(v.ips), IPsCapped: v.capped})
	}
	return out
}

func topRows(rows []Row, n int) []Row {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Key < rows[j].Key
	})
	if len(rows) > n {
		rows = rows[:n]
	}
	return rows
}
