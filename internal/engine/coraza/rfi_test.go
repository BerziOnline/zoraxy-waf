package coraza

import (
	"encoding/json"
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/profiles"
)

func TestMattermostV4RFI(t *testing.T) {
	p, ok := profiles.Get("mattermost")
	if !ok || p.Version < 4 {
		t.Fatal("Mattermost v4 or newer required")
	}
	cases := []struct{ method, path, argument, body string }{
		{"POST", "/api/v4/posts", "json.message", `{"message":"https://example.org/x can you check this?"}`},
		{"PUT", "/api/v4/posts/*/patch", "json.message", `{"message":"https://example.org/x can you check this?"}`},
		{"PATCH", "/plugins/focalboard/api/v2/boards/*/blocks/*", "json.title", `{"title":"https://example.org/x can you check this?"}`},
		{"POST", "/plugins/focalboard/api/v2/boards/*/blocks", "json.*.title", `[{"title":"https://example.org/x can you check this?"},{"title":"https://example.org/y can you check this?"}]`},
	}
	for _, tc := range cases {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			opts := engine.Options{Exclusions: []engine.Exclusion{{RuleID: 911100}}}
			found := false
			for _, ex := range p.Exceptions {
				if ex.Method == tc.method && ex.Path == tc.path {
					for _, id := range ex.Rules {
						opts.Exclusions = append(opts.Exclusions, engine.Exclusion{RuleID: id, Argument: ex.Argument})
						if id == 931120 && ex.Argument == tc.argument {
							found = true
						}
					}
				}
			}
			if !found {
				t.Fatal("missing profile entry")
			}
			r := post(strings.ReplaceAll(tc.path, "*", "abc123"), "application/json", tc.body)
			r.Method = tc.method
			baseline := inspect(t, r, engine.Options{Exclusions: methodOnly(opts)})
			if !baseline.Interrupted || !hasRuleInRange(baseline, 931120, 931120) {
				t.Fatal("baseline must detect RFI", ruleIDs(baseline))
			}
			if d := inspect(t, r, opts); d.Interrupted {
				t.Fatal("profile must allow prose", ruleIDs(d))
			}
			r = post(r.RawURI, "application/json", `{"unrelated":"https://example.org/remote.php?"}`)
			r.Method = tc.method
			if d := inspect(t, r, opts); !d.Interrupted || !hasRuleInRange(d, 931120, 931120) {
				t.Fatal("unrelated RFI escaped", ruleIDs(d))
			}
			if tc.argument == "json.*.title" {
				for _, body := range []string{`{"title":"https://example.org/x?"}`, `[{"nested":{"title":"https://example.org/x?"}}]`, `[{"title_extra":"https://example.org/x?"}]`} {
					r = post(r.RawURI, "application/json", body)
					if d := inspect(t, r, opts); !hasRuleInRange(d, 931120, 931120) {
						t.Fatal("target regex not anchored", ruleIDs(d))
					}
				}
			}
		})
	}
}

func TestRFIValueSpacesUsesTransformedMatchValue(t *testing.T) {
	// CRS 931120 uses t:none: %20 in JSON is NOT decoded by this rule.
	// The companion test below pins transformed operator input independently.
	for _, tc := range []struct {
		name, value string
		want        bool
	}{
		{"bare", "https://a.b/c?", false}, {"sentence", "https://a.b/c warum?", true},
		{"tab", "https://a.b/c\twarum?", true}, {"newline", "https://a.b/c\nwarum?", true},
		{"encoded-space", "https://a.b/c%20warum?", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := json.Marshal(map[string]string{"message": tc.value, "unrelated": "not the matched value with spaces"})
			d := inspect(t, post("/api/v4/posts", "application/json", string(b)), engine.Options{})
			found := false
			for _, m := range d.Matches {
				if m.RuleID == 931120 {
					found = true
					raw, _ := json.Marshal(m)
					var fields map[string]any
					_ = json.Unmarshal(raw, &fields)
					if got, ok := fields["value_spaces"]; !ok || got != tc.want {
						t.Fatalf("value_spaces got %v present %v want %v", got, ok, tc.want)
					}
					if strings.Contains(string(raw), "a.b") || strings.Contains(string(raw), "warum") {
						t.Fatal("value leaked")
					}
				}
			}
			if !found {
				t.Fatal("931120 did not match")
			}
		})
	}
}
