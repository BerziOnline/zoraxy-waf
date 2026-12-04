package coraza

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

func TestParserBudgetDoesNotHideInspectableURLAttack(t *testing.T) {
	e := fieldEngine(t, 1200)
	bodies := map[string]string{
		"json_memory": memoryBody(),
		"json_depth":  strings.Repeat(`{"a":`, 1030) + `0` + strings.Repeat(`}`, 1030),
	}
	for reason, body := range bodies {
		for _, mode := range []string{config.FieldOverflowPrefix, config.FieldOverflowBlock} {
			for _, cut := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/cut=%t", reason, mode, cut), func(t *testing.T) {
					r := limitReq("POST", "/api?q="+q(limitSQLi), "application/json", body)
					r.BodyTruncated = cut
					d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, MaxFields: 1200, FieldOverflow: mode})
					if err != nil || !d.Interrupted || !hasRuleInRange(d, 942000, 942999) {
						t.Fatalf("body resource limit hid URL detection: reason=%s interrupted=%v matches=%+v err=%v", d.InspectionLimit, d.Interrupted, d.Matches, err)
					}
				})
			}
		}
	}
}
