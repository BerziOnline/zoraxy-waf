package events

import (
	"strings"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

// Attack categories derived from OWASP CRS rule-ID families. Shown in the
// overview donut and event list; "Other" for engines without CRS IDs.
var crsFamilies = []struct {
	from, to int
	name     string
}{
	{911000, 912000, "Method not allowed"},
	{913000, 914000, "Scanner / bot"},
	{920000, 921000, "Protocol violation"},
	{921000, 922000, "Protocol attack"},
	{922000, 923000, "Multipart abuse"},
	{930000, 931000, "File inclusion (LFI)"},
	{931000, 932000, "Remote file inclusion"},
	{932000, 933000, "Command injection (RCE)"},
	{933000, 934000, "PHP injection"},
	{934000, 935000, "Generic attack / SSRF"},
	{941000, 942000, "Cross-site scripting (XSS)"},
	{942000, 943000, "SQL injection"},
	{943000, 944000, "Session fixation"},
	{944000, 945000, "Java attack"},
}

// Category names a CRS rule family in plain words; "" for non-detection rules.
func Category(ruleID int) string {
	if nonDetection(ruleID) {
		return ""
	}
	if config.IsFieldLimitRule(ruleID) {
		return "Too many fields"
	}
	for _, f := range crsFamilies {
		if ruleID >= f.from && ruleID < f.to {
			return f.name
		}
	}
	if ruleID > 0 {
		return "Other rule"
	}
	return ""
}

// FirstRule is the first detection rule of an event (scoring and setup
// rules skipped); ok is false when no detection rule matched. A field limit
// rule comes first: it rejected the request before the others were scored.
func (ev Event) FirstRule() (m engine.Match, ok bool) {
	for _, m := range ev.Matches {
		if config.IsFieldLimitRule(m.RuleID) {
			return m, true
		}
	}
	for _, m := range ev.Matches {
		if Category(m.RuleID) != "" {
			return m, true
		}
	}
	return engine.Match{}, false
}

// CapacityExhausted starts the error of a request that was turned away or
// passed on because inspection capacity ran out (no inspection took place).
const CapacityExhausted = "Inspection capacity exhausted"

// Error texts of the capacity paths before events carried NotInspected.
var uninspectedErrors = []string{CapacityExhausted, "Not started:", "Client share exceeded:", "Additional rejections in the same minute:"}

// Uninspected: the event stands for a request that was turned away or passed
// on without inspection (capacity, client share, deadline). It is stored as
// blocked or would-block, but it is no attack: the rankings do not count it.
func (ev Event) Uninspected() bool {
	if ev.NotInspected {
		return true
	}
	if ev.Coverage != "unknown" || len(ev.Matches) > 0 {
		return false
	}
	for _, p := range uninspectedErrors {
		if strings.HasPrefix(ev.Error, p) {
			return true
		}
	}
	return false
}

// Category of an event: the first detection rule's family, else what happened.
func (ev Event) Category() string {
	switch ev.Action {
	case ActionError:
		return "Inspection error"
	case ActionOversize:
		if ev.Partial == PartialFields {
			return "Too many fields"
		}
		return "Body too large"
	}
	if m, ok := ev.FirstRule(); ok {
		return Category(m.RuleID)
	}
	if len(ev.Matches) > 0 {
		return "Engine rule"
	}
	return "Unknown"
}

// Where names the part of the request the first detection rule matched, in
// plain words: "field q", "header User-Agent", "path". "" when unknown.
func (ev Event) Where() string {
	m, _ := ev.FirstRule()
	for _, t := range m.Targets {
		if w := where(t); w != "" {
			return w
		}
	}
	return ""
}

func where(target string) string {
	coll, key, _ := strings.Cut(target, ":")
	// The key is a name the client chose. It reaches alerts and reports, so
	// only a plain name is shown: no line breaks, mentions or formatting.
	named := func(what string) string {
		switch {
		case key == "":
			return what
		case !plainName(key):
			return what + " (unusual name)"
		}
		return what + " " + key
	}
	switch coll {
	case "ARGS", "ARGS_GET", "ARGS_POST":
		return named("field")
	case "ARGS_NAMES", "ARGS_GET_NAMES", "ARGS_POST_NAMES":
		return named("field name")
	case "REQUEST_HEADERS":
		return named("header")
	case "REQUEST_HEADERS_NAMES":
		return named("header name")
	case "REQUEST_COOKIES":
		return named("cookie")
	case "REQUEST_COOKIES_NAMES":
		return named("cookie name")
	case "REQUEST_FILENAME", "REQUEST_BASENAME", "REQUEST_URI", "REQUEST_URI_RAW", "REQUEST_LINE":
		return "path"
	case "QUERY_STRING":
		return "query"
	case "REQUEST_BODY", "XML":
		return "body"
	case "FILES", "FILES_NAMES":
		return named("upload")
	case "REQUEST_METHOD":
		return "method"
	case "REQUEST_PROTOCOL":
		return "protocol"
	}
	return ""
}

// plainName: letters, digits and . _ - [ ] only, at most 48 characters
// (json.attachments.0.text, user[email], X-Forwarded-For).
func plainName(s string) bool {
	if len(s) > 48 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-[]", c)) {
			return false
		}
	}
	return true
}
