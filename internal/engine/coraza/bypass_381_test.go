package coraza

import (
	"strconv"
	"testing"

	"zoraxy-waf-plugin/internal/engine"
)

// Coraza 3.8.1 closed inspection bypasses that a backend can turn into an
// attack: two JSON keys that differ only in case overwrote each other, so
// {"id":"<attack>","ID":"42"} passed while a case-sensitive backend reads id.
func TestBypassesClosedInCoraza381(t *testing.T) {
	sqli := `1' OR 1=1--`
	for name, c := range map[string]struct {
		ct   []string
		body string
	}{
		"json keys differing in case":              {[]string{"application/json"}, `{"id":"` + sqli + `","ID":"42"}`},
		"json keys differing in case, other order": {[]string{"application/json"}, `{"ID":"42","id":"` + sqli + `"}`},
		"two content types, json first":            {[]string{"application/json", "text/plain"}, `{"id":"` + sqli + `"}`},
	} {
		r := &engine.Request{Method: "POST", RawURI: "/api", Host: "shop.example", ClientIP: "203.0.113.10",
			Header: map[string][]string{"Content-Type": c.ct, "Content-Length": {strconv.Itoa(len(c.body))}, "User-Agent": {"Mozilla/5.0"}, "Accept": {"*/*"}}, Body: []byte(c.body)}
		if d := inspect(t, r, engine.Options{}); !d.Interrupted || !hasRuleInRange(d, 942000, 942999) {
			t.Errorf("%s: the attack must be found: interrupted=%v rules=%v", name, d.Interrupted, ruleIDs(d))
		}
	}
}
