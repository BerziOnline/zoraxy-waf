package coraza

import (
	"context"
	"testing"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	corazawaf "github.com/corazawaf/coraza/v3"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

// A chain, total argument count and accumulated score see URL and body in the
// SAME transaction. Splitting the input into independent WAF runs fails this.
func TestFieldPolicyCrossSourceTransactionSemantics(t *testing.T) {
	e := fieldEngine(t, 8)
	rules := directives(1, 5, 8) + `
SecRule ARGS_GET:url "@streq one" "id:10001,phase:2,pass,nolog,setvar:tx.probe_score=+1"
SecRule ARGS_POST:json.body "@streq two" "id:10002,phase:2,pass,nolog,setvar:tx.probe_score=+1"
SecRule &ARGS "@eq 16" "id:10003,phase:2,deny,status:409,msg:'Combined transaction',chain"
SecRule TX:probe_score "@eq 2" "t:none"
`
	w, err := corazawaf.NewWAF(corazawaf.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(rules))
	if err != nil {
		t.Fatal(err)
	}
	e.Close()
	e.wafs[config.FieldConfiguration{ParanoiaLevel: 1, MaxFields: 8}] = w
	for _, mode := range []string{config.FieldOverflowBlock, config.FieldOverflowPrefix} {
		r := limitReq("POST", "/api?"+fillerForm(7, "url=one"), "application/json", fillerJSON(7, "body", "two"))
		d := runFields(t, e, r, 8, mode)
		if !d.Interrupted || d.Status != 409 || d.FieldLimit || !hasRuleInRange(d, 10003, 10003) {
			t.Fatalf("count/chain/score split: %+v", d)
		}
	}
}

func TestFieldPolicy4800Scalars(t *testing.T) {
	e := fieldEngine(t, 4800)
	for _, kind := range []string{"url", "form", "json"} {
		for _, last := range []string{"v", limitSQLi} {
			d, err := e.Inspect(context.Background(), fieldRequest(kind, 4800, last), engine.Options{ParanoiaLevel: 1, MaxFields: 4800, FieldOverflow: config.FieldOverflowBlock})
			if err != nil || d.FieldLimit || d.Interrupted != (last == limitSQLi) {
				t.Fatalf("%s last attack=%v: %+v %v", kind, last == limitSQLi, d, err)
			}
		}
	}
}
