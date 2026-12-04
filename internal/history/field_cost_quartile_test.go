package history

import (
	"testing"
	"time"
)

func TestFieldCostUpperQuartile(t *testing.T) {
	s := New(t.TempDir(), time.Now)
	for i := 0; i < 30; i++ {
		s.RecordFieldCost(1000, 100)
	}
	for i := 0; i < 20; i++ {
		s.RecordFieldCost(1000, 500)
	}
	if c := s.FieldCost(); c.MSPerField != .5 || c.Samples != 50 {
		t.Fatal(c)
	}
}
