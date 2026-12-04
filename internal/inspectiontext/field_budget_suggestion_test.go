package inspectiontext

import (
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/fieldbudget"
)

func TestURLSuggestionWithoutBodyEvidence(t *testing.T) {
	s := fieldbudget.Suggest(fieldbudget.Cost{}, 2500, 1000, 10000, fieldbudget.Evidence{Max: 3000, Complete: 3000})
	text := LimitExplanation("url_fields", "blocked", "", 3000, 1000, 0, 1, 2500, Context{Suggestion: &s})
	if strings.Contains(text, "body") || strings.Contains(text, "KiB") {
		t.Fatal(text)
	}
}

func TestNeutralFieldFallback(t *testing.T) {
	for _, reason := range []string{"fields", "body_fields", "url_fields"} {
		text := LimitExplanation(reason, "allowed_partial", "structured", 6395, 777, 0, 5, 2500)
		want := "To check more fields here: WAF → Events → this request."
		if !strings.HasSuffix(text, want) || strings.Contains(text, "≈") || strings.Contains(text, "64 KiB") || strings.Contains(text, "1000") || strings.Contains(text, "10000") {
			t.Error(text)
		}
		if reason == "url_fields" && strings.Contains(text, "body") {
			t.Error(text)
		}
	}
}
