package events

import "sort"

// NewestSnapshot keeps bounded scratch space even when retention contains far
// more than limit records. As in List, the later copy wins on a timestamp tie.
func (s *Store) NewestSnapshot(limit int) ([]Event, uint64) {
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	s.refreshFilesLocked()
	generation := s.generation.Load()
	if limit <= 0 {
		return nil, generation
	}
	type item struct {
		ev  *Event
		seq int
	}
	kept := make(map[string]item)
	batch := make([]item, 0, limit)
	trim := func() {
		batch = batch[:0]
		for _, it := range kept {
			batch = append(batch, it)
		}
		sort.Slice(batch, func(i, j int) bool {
			a, b := batch[i], batch[j]
			if a.ev.Time.Equal(b.ev.Time) {
				return a.seq > b.seq
			}
			return a.ev.Time.After(b.ev.Time)
		})
		if len(batch) > limit {
			for _, it := range batch[limit:] {
				delete(kept, it.ev.ID)
			}
			batch = batch[:limit]
		}
	}
	seq := 0
	add := func(ev *Event) {
		seq++
		if old, ok := kept[ev.ID]; ok && old.ev.Time.After(ev.Time) {
			return
		}
		kept[ev.ID] = item{ev, seq}
		if len(kept) >= 2*limit {
			trim()
		}
	}
	for i := s.maxFiles; i >= 0; i-- {
		if f := s.files[s.filePath(i)]; f != nil {
			for j := range f.rows {
				add(&f.rows[j])
			}
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, start := s.next, 0
	if s.full {
		n, start = len(s.ring), s.next
	}
	for i := 0; i < n; i++ {
		add(&s.ring[(start+i)%len(s.ring)])
	}
	trim()
	rows := make([]Event, len(batch))
	for i, it := range batch {
		rows[i] = *it.ev
	}
	return rows, generation
}
