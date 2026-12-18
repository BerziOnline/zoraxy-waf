package coraza

import (
	"net/url"
	"testing"

	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/profiles"
)

// The profile security gate itself (every bundled profile field against the
// attack set) lives in internal/profiles/attackgate, shared with the community
// catalogue checks.

// The Immich mobile app sends Content-Type text/plain on its bodyless version
// check. The Immich profile lets that request through; attacks on it still
// block. The path scope is tested in the service (TestImmichProfileScope).
func TestImmichProfileAllowsTheAppVersionCheckOnly(t *testing.T) {
	p, ok := profiles.Get("immich")
	if !ok {
		t.Fatal("immich profile missing")
	}
	var opts engine.Options
	for _, e := range p.Exceptions {
		if e.Method == "GET" && e.Path == "/api/server/version" {
			for _, id := range e.Rules {
				opts.Exclusions = append(opts.Exclusions, engine.Exclusion{RuleID: id, Argument: e.Argument})
			}
		}
	}
	app := func(path string) *engine.Request {
		r := get(path)
		r.Header["Content-Type"] = []string{"text/plain; charset=utf-8"}
		r.Header["User-Agent"] = []string{"immich-android/3.0.2"}
		return r
	}
	if d := inspect(t, app("/api/server/version"), engine.Options{}); !d.Interrupted || !hasRuleInRange(d, 920420, 920420) {
		t.Fatalf("without the profile CRS 920420 must block the app request: %v", ruleIDs(d))
	}
	if d := inspect(t, app("/api/server/version"), opts); d.Interrupted {
		t.Fatalf("with the profile the version check must pass: %v", ruleIDs(d))
	}
	if d := inspect(t, app("/api/server/version?q="+url.QueryEscape("' OR 1=1--")), opts); !d.Interrupted || !hasRuleInRange(d, 942000, 942999) {
		t.Fatalf("attacks on the version path must still block: %v", ruleIDs(d))
	}
}

// methodOnly keeps only the method-rule exclusion, so the baseline measures
// the rule set without the profile's field exceptions.
func methodOnly(o engine.Options) []engine.Exclusion {
	for _, e := range o.Exclusions {
		if e.RuleID == 911100 {
			return []engine.Exclusion{e}
		}
	}
	return nil
}
