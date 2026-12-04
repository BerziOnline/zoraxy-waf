package fieldbudget

import (
	"strings"
	"testing"
)

func TestCompleteWarningExactText(t *testing.T) {
	s := Suggest(Cost{MSPerField: .34, Samples: 5, Source: "measured"}, 2500, 1000, 10000, Evidence{Max: 6395, Complete: 1411})
	want := "Some deliveries here have more fields than this machine should check per request (6395 fields ≈ 2.2 s; safe budget 2500 fields). Ask the sender to split them into parts of at most 2000 fields."
	if s.Warning != want {
		t.Fatal(s.Warning)
	}
	e := Evidence{}
	e.Observe(1411, false, 0)
	e.Observe(6395, false, 0, true)
	s = Suggest(s.Cost, 2500, 1000, 10000, e)
	if !e.MaxCut || e.Complete != 1411 || s.ByteWarning != "" || !strings.Contains(s.Warning, "at least 6395") {
		t.Fatal(s)
	}
}

func TestBudgetWarningTruth(t *testing.T) {
	c := Cost{MSPerField: .34, Samples: 5, Source: "measured"}
	e := Evidence{}
	e.Observe(500, true, 65536)
	s := Suggest(c, 2500, 1000, 10000, e)
	if s.Warning != "" || s.ByteWarning == "" {
		t.Errorf("byte cut is not a time warning: %+v", s)
	}
	e.Observe(1411, false, 65536)
	e.Observe(6395, false, 65536)
	s = Suggest(c, 2500, 1000, 10000, e)
	want := "Some deliveries here have more fields than this machine should check per request (6395 fields ≈ 2.2 s; safe budget 2500 fields). Ask the sender to split them into parts of at most 2500 fields."
	if s.Warning != want {
		t.Error(s.Warning)
	}
	e = Evidence{}
	e.Observe(1411, false, 65536)
	e.Observe(6395, true, 65536)
	s = Suggest(c, 2500, 1000, 10000, e)
	want = "Some deliveries here have more fields than this machine should check per request (at least 6395 fields, ≈ 2.2 s or more; safe budget 2500 fields). Ask the sender to split them into parts of at most 2000 fields."
	if s.Warning != want {
		t.Error(s.Warning)
	}
	if !strings.Contains(s.Notice(), "'Check up to 2000 fields here'") {
		t.Error(s.Notice())
	}
	e.Observe(7000, false, 65536)
	s = Suggest(c, 2500, 1000, 10000, e)
	if strings.Contains(s.Warning, "at least") {
		t.Error("smaller cut must not taint larger complete count", s.Warning)
	}
}

func TestCoversNeverClaimsAllFieldsForCutBodies(t *testing.T) {
	for _, e := range []Evidence{
		{Max: 1500, MaxCut: true, ByteLimit: 65536},
		{Max: 1200, Complete: 1200, ByteLimit: 65536},
	} {
		s := Suggest(Cost{MSPerField: 0.3, Samples: 5, Source: "measured"}, 2500, 1000, 10000, e)
		if s.N < e.Max {
			t.Fatalf("budget %d below lower bound %d", s.N, e.Max)
		}
		if s.Covers() || strings.HasPrefix(s.Label(), "Check all fields") {
			t.Fatalf("cut evidence %+v gave %q", e, s.Label())
		}
	}
	s := Suggest(Cost{MSPerField: 0.3, Samples: 5, Source: "measured"}, 2500, 1000, 10000, Evidence{Max: 1400, Complete: 1400})
	if !s.Covers() || s.Label() != "Check all fields here (up to 2000)" {
		t.Fatal(s.Label())
	}
}
