package community

import (
	"bytes"
	"testing"
)

func FuzzProposal(f *testing.F) {
	wire, _, _ := Preview(sample())
	f.Add(wire)
	f.Add([]byte(`{"host":"private.invalid"}`))
	f.Add([]byte(`{"rules":null}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParseProposal(b)
		if err != nil {
			return
		}
		got, hash, err := Preview(p)
		if err != nil || !bytes.Equal(got, b) || len(hash) != 64 || p.Validate() != nil {
			t.Fatal("accepted proposal does not roundtrip through gate")
		}
	})
}
