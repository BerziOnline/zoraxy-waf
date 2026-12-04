package service

import (
	"testing"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/learning"
)

func TestConditionalProtocolDoesNotClaimWholeFindingCoverage(t *testing.T) {
	f := &learning.Finding{Method: "POST", Path: "/api/items"}
	for _, ex := range []config.Exception{
		{Host: "app.example", Method: "POST", Path: f.Path, RuleID: 920180, Protocol: "empty-body"},
		{Host: "app.example", Method: "POST", Path: f.Path, RuleID: 920420, Protocol: "body-form"},
	} {
		if exceptionCovers(ex, "app.example", f, learning.Rule{ID: ex.RuleID}) {
			t.Fatal("old finding has no body/type evidence; cannot claim every request is covered", ex)
		}
	}
}
