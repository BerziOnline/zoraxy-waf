package history

import (
	"testing"
	"time"
)

func TestFieldCostQuartileWindowRestart(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, time.Now)
	if c := s.FieldCost(); c.Source != "estimate" || c.MSPerField != 0.5 || c.Samples != 0 {
		t.Fatal(c)
	}
	s.RecordFieldCost(199, 10)
	s.RecordFieldCost(200, 0)
	if s.FieldCost().Samples != 0 {
		t.Fatal("ineligible samples")
	}
	for i := 0; i < 49; i++ {
		s.RecordFieldCost(1000, 375)
	}
	s.RecordFieldCost(1000, 100000)
	if c := s.FieldCost(); c.MSPerField != 0.375 || c.Samples != 50 || c.Source != "measured" {
		t.Fatal(c)
	}
	for i := 0; i < 50; i++ {
		s.RecordFieldCost(1000, 500)
	}
	if s.FieldCost().MSPerField != 0.5 {
		t.Fatal("not a rolling window")
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if c := New(dir, time.Now).FieldCost(); c.Samples != 50 || c.Source != "measured" || c.MSPerField != 0.5 {
		t.Fatal(c)
	}
}
