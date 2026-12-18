package coraza

import (
	"context"
	"testing"

	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/fieldscope"
)

// Coraza compares exclusion keys in lower case: a literal key and a key
// pattern lift the rule from the field whatever case either is written in.
func TestExclusionKeysIgnoreCase(t *testing.T) {
	e, err := New([]int{1}, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	r := post("/blocks", "application/json", `[{"Title":"1' OR 1=1-- -"}]`)
	base, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRuleInRange(base, 942100, 942100) {
		t.Fatalf("942100 must detect the attack: %+v", base)
	}
	for _, field := range []string{"json.0.Title", "json.0.title", "json.*.Title", "json.*.title"} {
		d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, Exclusions: []engine.Exclusion{{RuleID: 942100, Argument: field}}})
		if err != nil {
			t.Fatal(err)
		}
		if hasRuleInRange(d, 942100, 942100) {
			t.Errorf("an exclusion for %s must lift 942100 from json.0.Title", field)
		}
	}
	// A pattern that is not valid as saved (a name that looks like a private
	// token) stays without effect, also once lower-cased.
	const token = "AbCdEfGhIjKlMnOpQrStUvWxYz"
	if fieldscope.Canonical("json.*." + token) {
		t.Fatal("precondition: the mixed-case token must not be a valid pattern part")
	}
	r = post("/blocks", "application/json", `[{"`+token+`":"1' OR 1=1-- -"}]`)
	d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, Exclusions: []engine.Exclusion{{RuleID: 942100, Argument: "json.*." + token}}})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRuleInRange(d, 942100, 942100) {
		t.Error("an invalid pattern must not lift a rule")
	}
}
