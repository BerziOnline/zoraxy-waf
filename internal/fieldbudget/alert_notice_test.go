package fieldbudget

import (
	"strings"
	"testing"
)

// Limit 1000, safe budget 1000, deliveries of up to 2200 fields from an
// app. Raising is not offered (the budget is not
// above the limit), the app is not asked to split, the byte note only
// belongs to a cut body.
func TestAlertNoticeFitsLimitAndSender(t *testing.T) {
	c := Cost{MSPerField: .85, Samples: 10, Source: "measured"}
	e := Evidence{}
	e.Observe(2200, false, 0)
	e.Observe(500, true, 65536)
	s := Suggest(c, 2500, 1000, 10000, e)
	if s.N != 1000 || s.Cap != 1000 || s.Warning == "" {
		t.Fatalf("fixture: %+v", s)
	}
	app := s.AlertNotice(1000, false, false)
	if strings.Contains(app, "open the request") || strings.Contains(app, "Ask the sender") || strings.Contains(app, "64 KiB") ||
		!strings.Contains(app, "(2200 fields ≈ 1.9 s; safe budget 1000 fields).") || !strings.Contains(app, "If the sender is an app of yours") {
		t.Fatalf("app: %s", app)
	}
	program := s.AlertNotice(1000, true, true)
	if !strings.Contains(program, "Ask the sender to split them into parts of at most 1000 fields.") || !strings.Contains(program, "Only the first 64 KiB") {
		t.Fatalf("program: %s", program)
	}
	// A budget above the limit is offered with its cost.
	s = Suggest(Cost{MSPerField: .375, Samples: 5, Source: "measured"}, 2500, 1000, 10000, Evidence{Max: 1450, Complete: 1450})
	if got := s.AlertNotice(1000, false, false); !strings.HasPrefix(got, "To check more fields here, open the request in the WAF and choose 'Check all fields here (up to 2000)' (≈ 750 ms).") {
		t.Fatalf("offer: %s", got)
	}
}
