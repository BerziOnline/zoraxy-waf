package service

import (
	"encoding/json"
	"testing"
)

func TestQoSZeroStatsSerializeAllNumbers(t *testing.T) {
	s := &Service{}
	b, e := json.Marshal(s.QoS())
	if e != nil {
		t.Fatal(e)
	}
	var v map[string]json.RawMessage
	if e = json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	for _, lane := range []string{"light", "heavy"} {
		var m map[string]float64
		if e = json.Unmarshal(v[lane], &m); e != nil {
			t.Fatal(e)
		}
		for _, k := range []string{"checked", "inspected", "never_started", "finished_late", "core_passed", "client_share", "wait_p95_ms", "inspect_p95_ms"} {
			if n, ok := m[k]; !ok || n != 0 {
				t.Fatal(lane, k, m)
			}
		}
	}
}
