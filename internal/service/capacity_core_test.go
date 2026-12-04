//go:build capacitybench

package service

import "testing"

func TestCapacityClassCounters(t *testing.T) {
	s := &Service{}
	s.capacityRecord("/qos/short", true)
	s.capacityRecord("/qos/large", false)
	s.capacityRecord("/untracked", true)
	m := s.capacitySnapshot().(map[string]capacityClass)
	if m["short"].Checked != 1 || m["large"].Unchecked != 1 || len(m) != 2 {
		t.Fatal(m)
	}
}
