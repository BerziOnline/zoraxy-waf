package admission

import "testing"

func TestDominanceRequiresBoth(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ids       []Identity
		candidate Identity
	}{
		{"cdn", []Identity{{"cdn", "u1"}, {"cdn", "u2"}, {"cdn", "u3"}}, Identity{"cdn", "u1"}},
		{"proxy-no-append", []Identity{{"chosen1", "proxy"}, {"chosen2", "proxy"}, {"chosen3", "proxy"}}, Identity{"chosen1", "proxy"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(Limits{Total: 2, Heavy: 1})
			q := &a.lanes[Heavy]
			for _, id := range tc.ids {
				q.countID(id, 1)
			}
			if q.dominates(tc.candidate) {
				t.Fatal("shared address alone cannot establish a dominating client")
			}
			for _, id := range tc.ids {
				q.countID(id, -1)
			}
			zero(t, a)
		})
	}
}
