package events

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
)

// Cache only retained files; append reads decode just new complete lines.
type cachedFile struct {
	info   os.FileInfo
	offset int64
	rows   []Event
}

// One last-query cache bounds memory independently of the number of filters.
type cachedQuery struct {
	filter     Filter
	generation uint64
	rows       []Event
}

// readEventLine drains oversized lines in fixed-size fragments. Its retained
// buffer never exceeds 1 MiB; an unfinished last line is retried on append.
func readEventLine(r *bufio.Reader) (line []byte, consumed int64, err error) {
	const maxLine = 1 << 20
	oversized := false
	for {
		fragment, e := r.ReadSlice('\n')
		consumed += int64(len(fragment))
		if !oversized {
			if consumed > maxLine {
				oversized = true
				line = nil
			} else {
				if int(consumed) > cap(line) {
					grown := make([]byte, len(line), min(maxLine, max(int(consumed), 2*cap(line))))
					copy(grown, line)
					line = grown
				}
				line = append(line, fragment...)
			}
		}
		if e == bufio.ErrBufferFull {
			continue
		}
		return line, consumed, e
	}
}

func (s *Store) filePath(i int) string {
	name := filepath.Join(s.dir, fileName)
	if i > 0 {
		name += fmt.Sprintf(".%d", i)
	}
	return name
}

// refreshFilesLocked shares the writer's disk transaction and leaves query
// selection alone. Generation also changes for external file replacement.
func (s *Store) refreshFilesLocked() {
	next := make(map[string]*cachedFile)
	changed := false
	for i := s.maxFiles; i >= 0; i-- {
		name := s.filePath(i)
		file, err := os.Open(name)
		if err != nil {
			continue
		}
		info, err := file.Stat()
		if err != nil {
			file.Close()
			continue
		}
		c := s.files[name]
		if c == nil || !os.SameFile(c.info, info) || c.info.Size() != info.Size() || !c.info.ModTime().Equal(info.ModTime()) {
			changed = true
		}
		if c == nil || !os.SameFile(c.info, info) || info.Size() < c.offset || info.Size() == c.offset && !info.ModTime().Equal(c.info.ModTime()) {
			c = &cachedFile{info: info}
		}
		if info.Size() > c.offset {
			file.Seek(c.offset, io.SeekStart)
			r := bufio.NewReader(io.LimitReader(file, info.Size()-c.offset))
			for {
				line, n, err := readEventLine(r)
				if err != nil {
					break
				}
				c.offset += n
				var ev Event
				if len(line) > 0 && json.Unmarshal(line, &ev) == nil {
					c.rows = append(c.rows, ev)
				}
			}
		}
		c.info = info
		file.Close()
		next[name] = c
	}
	changed = changed || len(next) != len(s.files)
	s.files = next
	if changed {
		s.generation.Add(1)
	}
}

func (s *Store) List(f Filter) []Event {
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	s.refreshFilesLocked()
	return s.listLocked(f, true)
}

// Generation includes retention, append and external file replacement. The
// unchanged case stats the bounded file set; it does not traverse events.
func (s *Store) Generation() uint64 {
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	s.refreshFilesLocked()
	return s.generation.Load()
}

// Snapshot leaves the UI's last-query cache intact. Capture the generation
// before taking the ring snapshot: a concurrent Add must invalidate this view,
// never label older evidence with a newer generation.
func (s *Store) Snapshot() ([]Event, uint64) {
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	s.refreshFilesLocked()
	generation := s.generation.Load()
	return s.listLocked(Filter{}, false), generation
}
func (s *Store) listLocked(f Filter, cache bool) []Event {
	return s.listCountLocked(f, cache, nil)
}

// NewestSizeAndFieldEvents counts the rest without copying their full event records.
func (s *Store) NewestSizeAndFieldEvents(limit int) ([]Event, int) {
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	s.refreshFilesLocked()
	total := 0
	rows := s.listCountLocked(Filter{sizeOrFields: true, Limit: limit}, false, &total)
	return rows, total - len(rows)
}
func (s *Store) listCountLocked(f Filter, cache bool, total *int) []Event {
	generation := s.generation.Load()
	if q := s.queryCache; total == nil && q != nil && q.generation == generation && reflect.DeepEqual(q.filter, f) {
		return slices.Clone(q.rows)
	}
	all := make(map[string]*Event)
	order := make(map[string]int)
	seq := 0
	add := func(ev *Event) {
		if f.match(ev) {
			if old, ok := all[ev.ID]; !ok || !ev.Time.Before(old.Time) {
				all[ev.ID] = ev
				seq++
				order[ev.ID] = seq
			}
		}
	}
	for i := s.maxFiles; i >= 0; i-- {
		if c := s.files[s.filePath(i)]; c != nil {
			for j := range c.rows {
				add(&c.rows[j])
			}
		}
	}
	tail := s.ringList(Filter{})
	for i := len(tail) - 1; i >= 0; i-- {
		add(&tail[i])
	}
	out := make([]*Event, 0, len(all))
	for _, ev := range all {
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Time.Equal(out[j].Time) {
			return order[out[i].ID] > order[out[j].ID]
		}
		return out[i].Time.After(out[j].Time)
	})
	if total != nil {
		*total = len(out)
	}
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	rows := make([]Event, len(out))
	for i, ev := range out {
		rows[i] = *ev
	}
	f.RuleIDs = slices.Clone(f.RuleIDs)
	if cache {
		s.queryCache = &cachedQuery{filter: f, generation: generation, rows: slices.Clone(rows)}
	}
	return rows
}
