package events

import (
	"testing"

	"zoraxy-waf-plugin/internal/engine"
)

func TestWhere(t *testing.T) {
	for want, targets := range map[string][]string{
		"field q":           {"ARGS:q"},
		"field json.text":   {"ARGS_POST:json.text"},
		"header User-Agent": {"REQUEST_HEADERS:User-Agent"},
		"path":              {"REQUEST_FILENAME"},
		"cookie sid":        {"REQUEST_COOKIES:sid"},
		"":                  {"TX:blocking_inbound_anomaly_score"},
		// Names the client chose reach chat alerts: no mention, no Markdown, no line break.
		"field name (unusual name)": {"ARGS_NAMES:@channel **x**"},
		"field (unusual name)":      {"ARGS:a\nb"},
		"upload":                    {"FILES"},
		"field user[email]":         {"ARGS:user[email]"},
	} {
		ev := Event{Matches: []engine.Match{{RuleID: 949110, Targets: []string{"ARGS:ignored"}}, {RuleID: 942100, Targets: targets}}}
		if got := ev.Where(); got != want {
			t.Fatalf("%v: %q, want %q", targets, got, want)
		}
	}
}
