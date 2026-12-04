package coraza

import (
	"encoding/json"
	"testing"
)

func TestExamples(t *testing.T) {
	facts, err := RuleFacts()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id  int
		has bool
	}{{942100, true}, {920420, true}, {200002, false}, {942011, false}} {
		b, _ := json.Marshal(facts[tc.id])
		var row map[string]any
		json.Unmarshal(b, &row)
		if (row["has_tests"] == true) != tc.has {
			t.Fatalf("%d: %s", tc.id, b)
		}
	}
}
