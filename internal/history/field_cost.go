package history

import (
	"math"
	"sort"
	"zoraxy-waf-plugin/internal/fieldbudget"
)

func (s *Store) RecordFieldCost(fields int, ms float64) {
	if fields < 200 || ms <= 0 || math.IsNaN(ms) || math.IsInf(ms, 0) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v := ms / float64(fields)
	if len(s.fieldCosts) >= 50 {
		// Keep the newest 50 in place; no reallocation once full.
		n := copy(s.fieldCosts, s.fieldCosts[len(s.fieldCosts)-49:])
		s.fieldCosts = append(s.fieldCosts[:n], v)
	} else {
		s.fieldCosts = append(s.fieldCosts, v)
	}
	s.dirty = true
}
func (s *Store) FieldCost() fieldbudget.Cost {
	s.mu.Lock()
	defer s.mu.Unlock()
	values := append([]float64(nil), s.fieldCosts...)
	if len(values) == 0 {
		return (fieldbudget.Cost{}).Valid()
	}
	sort.Float64s(values)
	n := len(values)
	// Nearest-rank upper quartile: ceil(3*n/4), one-indexed.
	// Retain the more expensive quarter rather than letting a cheap majority
	// determine the offered budget. This is still an estimate, not a CPU bound.
	upper := values[(3*n+3)/4-1]
	return fieldbudget.Cost{MSPerField: upper, Samples: n, Source: "measured"}
}
