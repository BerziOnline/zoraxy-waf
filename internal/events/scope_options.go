package events

import (
	"strings"
	"zoraxy-waf-plugin/internal/fieldscope"
	"zoraxy-waf-plugin/internal/pathscope"
)

// FieldDescription names a normalized request field for both the event and its decision.
func FieldDescription(field string) string {
	if field == "" {
		return "the request"
	}
	quote := func(s string) string { return "“" + s + "”" }
	parts := strings.Split(field, ".")
	json := parts[0] == "json" && len(parts) > 1
	if json {
		parts = parts[1:]
	}
	n := len(parts)
	last := parts[n-1]
	text := "Field " + quote(last)
	parents := parts[:n-1]
	if n >= 3 && parts[n-2] == "*" {
		text += " in every entry of the list " + quote(parts[n-3])
		parents = parts[:n-3]
	}
	var context []string
	if len(parents) > 0 {
		context = append(context, "inside "+strings.Join(parents, " › "))
	}
	if json {
		context = append(context, "JSON data")
	}
	if len(context) > 0 {
		text += " (" + strings.Join(context, ", ") + ")"
	}
	return text
}

// WidenOptions never changes the proposed scope. Evidence must be on the
// same host and method and have the same normalised field and rule.
func WidenOptions(ev Event, kept []Event) []Suggestion {
	out := Suggest(ev)
	for i := range out {
		s := &out[i]
		if pre, _, ok := strings.Cut(s.Argument, ".*."); ok {
			expanded := pre + ".*.*"
			if fieldscope.Canonical(expanded) {
				for _, other := range out {
					if other.RuleID == s.RuleID && other.Argument != s.Argument && fieldscope.Matches(expanded, other.Argument) && fieldscope.Matches(expanded, s.Argument) {
						s.WidenField = expanded
						break
					}
				}
			}
		}
		parts := strings.Split(s.Path, "/")
		for _, other := range kept {
			if other.Host != ev.Host || other.Method != ev.Method || other.Path == ev.Path {
				continue
			}
			for _, o := range Suggest(other) {
				if o.RuleID != s.RuleID || o.Argument != s.Argument {
					continue
				}
				p := strings.Split(o.Path, "/")
				if len(p) != len(parts) {
					continue
				}
				diff := -1
				for k := range p {
					if p[k] != parts[k] {
						if diff != -1 {
							diff = -1
							break
						}
						diff = k
					}
				}
				if diff > 1 && diff < len(p)-1 && pathscope.SafeSegment(p[diff]) && pathscope.SafeSegment(parts[diff]) {
					p[diff] = "*"
					option := strings.Join(p, "/")
					if pathscope.Match(option, ev.Path) && pathscope.Match(option, other.Path) {
						s.WidenPath = option
						break
					}
				}
			}
			if s.WidenPath != "" {
				break
			}
		}
	}
	return out
}
