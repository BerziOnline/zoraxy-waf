package coraza

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	corazawaf "github.com/corazawaf/coraza/v3"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

func TestURLPolicyMigrationEngineDecisions(t *testing.T) {
	e := fieldEngine(t, 8)
	for _, mode := range []string{config.ModeLearn, config.ModeReport, config.ModeBlock} {
		for _, global := range []string{config.FieldOverflowBlock, config.FieldOverflowPrefix} {
			other := config.FieldOverflowBlock
			if global == other {
				other = config.FieldOverflowPrefix
			}
			path := filepath.Join(t.TempDir(), "config.json")
			raw := fmt.Sprintf(`{"mode":%q,"max_fields":8,"field_overflow":%q,"hosts":{"override.example":{"mode":"inherit","field_overflow":%q},"inherited.example":{"mode":"inherit"}}}`, mode, global, other)
			if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			c, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, host := range []string{"override.example", "inherited.example", "unknown.example"} {
				policy := c.Effective(host, "")
				for _, kind := range []string{"url", "json", "form"} {
					r := fieldRequest(kind, 9, "v")
					r.Host = host
					migrated, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, MaxFields: policy.MaxFields, URLMaxFields: policy.URLMaxFields, URLFieldOverflow: policy.URLFieldOverflow, FieldOverflow: policy.FieldOverflow})
					if err != nil {
						t.Fatal(err)
					}
					legacy, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, MaxFields: policy.MaxFields, FieldOverflow: policy.FieldOverflow})
					if err != nil || legacy.Interrupted != migrated.Interrupted || legacy.FieldLimit != migrated.FieldLimit || legacy.Status != migrated.Status {
						t.Fatalf("migration changed engine decision %s/%s/%s: legacy=%+v migrated=%+v err=%v", mode, host, kind, legacy, migrated, err)
					}
				}
			}
		}
	}
}

// Native prefix flags may be reset, but URL/body collections, chain matching
// and transaction variables must remain together with original counts.
func TestURLPolicyExplicitSingleTransactionCounts(t *testing.T) {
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
	for _, urlCount := range []int{8, 9} {
		r := limitReq("POST", "/api?url=one&"+fillerForm(urlCount-2, "last=v"), "application/json", fillerJSON(7, "body", "two"))
		d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, MaxFields: 8, URLFieldOverflow: "prefix", FieldOverflow: config.FieldOverflowBlock})
		if err != nil || !d.Interrupted || d.Status != 409 || d.FieldLimit != (urlCount == 9) || !hasRuleInRange(d, 10003, 10003) {
			t.Fatalf("transaction/count/chain changed at %d: %+v %v", urlCount, d, err)
		}
	}
}
