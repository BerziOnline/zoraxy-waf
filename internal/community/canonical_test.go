package community

import "testing"

// The community service writes the same bytes (contract.test.mjs).
func TestCanonicalEscapesLineAndParagraphSeparators(t *testing.T) {
	b, err := canonical(map[string]any{"a": "x\u2028y\u2029z", "k\u2028": 1})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"a":"x\u2028y\u2029z","k\u2028":1}`; string(b) != want {
		t.Fatalf("%s, want %s", b, want)
	}
}
