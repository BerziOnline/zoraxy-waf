package events

import (
	"slices"
	"testing"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

func hit(rule int, targets ...string) engine.Match {
	return engine.Match{RuleID: rule, Targets: targets}
}

func TestMixedAttack(t *testing.T) {
	for _, c := range []struct {
		name    string
		matches []engine.Match
		want    []string
	}{
		{"two types in one field", []engine.Match{hit(941100, "ARGS:comment"), hit(942100, "ARGS:comment"), hit(949110, "TX:score")}, []string{"Cross-site scripting (XSS)", "SQL injection"}},
		{"several rules of one type", []engine.Match{hit(942100, "ARGS:q"), hit(942190, "ARGS:q")}, nil},
		{"two types in different fields", []engine.Match{hit(941100, "ARGS:a"), hit(942100, "ARGS:b")}, nil},
		{"a format check is no attack type", []engine.Match{hit(920270, "ARGS:q"), hit(942100, "ARGS:q")}, nil},
		{"an unnamed rule family is no attack type", []engine.Match{hit(935100, "ARGS:q"), hit(942100, "ARGS:q")}, nil},
		{"no field known", []engine.Match{hit(941100, "REQUEST_HEADERS:User-Agent"), hit(930100, "REQUEST_URI_RAW")}, nil},
	} {
		if got := (Event{Matches: c.matches}).MixedAttack(); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestRuleBlock(t *testing.T) {
	attack := []engine.Match{hit(942100, "ARGS:q")}
	fields := config.FieldLimitRuleBody
	for _, c := range []struct {
		name string
		ev   Event
		want bool
	}{
		{"attack in the start of a large upload", Event{Action: ActionBlocked, Status: 403, InspectionLimit: "body", Matches: attack}, true},
		{"same, only recorded", Event{Action: ActionWouldBlock, Status: 403, InspectionLimit: "body", Matches: attack}, true},
		{"format rule in a cut body", Event{Action: ActionBlocked, Status: 403, InspectionLimit: "body", Matches: []engine.Match{hit(920420, "REQUEST_HEADERS:Content-Type")}}, true},
		{"attack before the client stopped sending", Event{Action: ActionBlocked, Status: 403, InspectionLimit: "body_wait", Matches: attack}, true},
		{"attack behind a field limit that lets pass", Event{Action: ActionBlocked, Status: 403, InspectionLimit: "fields", Matches: attack}, true},
		{"refused for its size, attack or not", Event{Action: ActionBlocked, Status: 413, InspectionLimit: "body", Matches: attack}, false},
		{"refused by the field limit", Event{Action: ActionBlocked, Status: 403, InspectionLimit: "fields", Matches: []engine.Match{hit(fields), hit(942100, "ARGS:q")}}, false},
		{"attack in the checked part of too complex JSON", Event{Action: ActionBlocked, Status: 403, InspectionLimit: "json_memory", Matches: attack}, true},
		{"refused for its complex JSON", Event{Action: ActionBlocked, Status: 400, InspectionLimit: "json_depth", Matches: attack}, false},
		{"passed partly checked", Event{Action: ActionOversize, InspectionLimit: "body"}, false},
		{"time ran out", Event{Action: ActionBlocked, Status: 403, InspectionLimit: "time", Matches: attack}, false},
		{"no limit involved", Event{Action: ActionBlocked, Status: 403, Matches: attack}, false},
	} {
		if got := c.ev.RuleBlock(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestStrongAttack(t *testing.T) {
	for _, c := range []struct {
		name    string
		matches []engine.Match
		want    *Strong
	}{
		{"three SQL checks in one field", []engine.Match{hit(942100, "ARGS:q"), hit(942190, "ARGS:q"), hit(942270, "ARGS:q"), hit(949110, "TX:score")}, &Strong{"SQL injection", 3}},
		{"two are often a false alarm", []engine.Match{hit(942100, "ARGS:q"), hit(942190, "ARGS:q")}, nil},
		{"spread over fields", []engine.Match{hit(942100, "ARGS:a"), hit(942190, "ARGS:b"), hit(942270, "ARGS:c")}, nil},
		{"one rule named twice", []engine.Match{hit(942100, "ARGS:q"), hit(942100, "ARGS:q"), hit(942190, "ARGS:q")}, nil},
		{"request smuggling", []engine.Match{hit(921110, "ARGS:a"), hit(921130, "ARGS:a")}, &Strong{"Protocol attack", 2}},
		{"format checks are no attack", []engine.Match{hit(920270, "ARGS:q"), hit(920271, "ARGS:q"), hit(920272, "ARGS:q")}, nil},
	} {
		if got := (Event{Matches: c.matches}).StrongAttack(); (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}
