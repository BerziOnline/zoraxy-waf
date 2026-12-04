package learning

import (
	"testing"
	"zoraxy-waf-plugin/internal/engine"
)

func TestGenericFieldGrouping(t *testing.T) {
	s := Open(t.TempDir())
	for _, field := range []string{"json.0.title", "json.1.title"} {
		e := ev("/blocks", "198.51.100.1", true, 932370)
		e.Matches = []engine.Match{{RuleID: 932370, Targets: []string{"ARGS:" + field}}}
		s.Record("mm.example", e, true)
	}
	h := s.Snapshot()["mm.example"]
	f := h.Findings[SortedKeys(h)[0]]
	if len(f.Rules) != 1 || f.Rules[0].Argument != "json.*.title" {
		t.Fatalf("ungrouped: %+v", f.Rules)
	}
}
