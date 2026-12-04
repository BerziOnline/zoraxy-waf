//go:build capacitybench

package service

import "sync"

// Exact two benchmark paths only; no unbounded per-route production stats.
type capacityCounters struct {
	mu           sync.Mutex
	short, large capacityClass
}
type capacityClass struct {
	Seen      uint64 `json:"seen"`
	Checked   uint64 `json:"checked"`
	Unchecked uint64 `json:"unchecked"`
}

func (s *Service) capacityRecord(path string, checked bool) {
	if path != "/qos/short" && path != "/qos/large" {
		return
	}
	c := &s.capacity
	c.mu.Lock()
	defer c.mu.Unlock()
	v := &c.short
	if path == "/qos/large" {
		v = &c.large
	}
	v.Seen++
	if checked {
		v.Checked++
	} else {
		v.Unchecked++
	}
}
func (s *Service) capacitySnapshot() any {
	c := &s.capacity
	c.mu.Lock()
	defer c.mu.Unlock()
	return map[string]capacityClass{"short": c.short, "large": c.large}
}
