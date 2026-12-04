package config

import "testing"

func TestQoSAutomaticLimits(t *testing.T) {
	c := Default()
	for _, fields := range []int{1000, 10000} {
		c.MaxFields = fields
		for cores := 1; cores <= 1024; cores++ {
			l, h := c.QoSLimits(cores)
			if l < 1 || l > 2*cores || l > c.MaxConcurrent || h < 1 || h > l || c.MaxFields*l > MaxExpandedFieldSlots {
				t.Fatalf("cores=%d fields=%d total=%d heavy=%d", cores, fields, l, h)
			}
		}
	}
	f, b := c.QoSClassification()
	if f != 64 || b != 4096 {
		t.Fatal(f, b)
	}
}
