package events

import (
	"net/netip"
	"slices"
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
	switch ev.LimitKind() {
	case "":
		return categoryUnknown
	case "body":
		return "Body too large"
	case "body_wait":
		return "Connection broke off"
	case "fields":
		return "Too many fields"
	case "json_depth", "json_memory":
		return "JSON too complex"
	case "request_head":
		return "Address or headers too long"
	}
	return "Not checked in time"
}

// categoryUnknown also named blocks by a limit before they had their own
// category; the rankings keep such rows for 32 days.
const categoryUnknown = "Unknown"

func (ev Event) inCategory(name string) bool {
	if name == categoryUnknown {
		_, rule := ev.FirstRule()
		return !rule && len(ev.Matches) == 0 && (ev.Action == ActionBlocked || ev.Action == ActionWouldBlock)
	}
	return ev.Category() == name
}

// ByteBlock is a block for what the WAF could not read: the body was over the
// limit (413), the client paused while sending it (408), its JSON was too
// complex (400) or method, address or
// headers were too long (400, 414, 431). Such a request stays blocked whatever rules it also touched,
// so allowing a rule would change nothing.
func (ev Event) ByteBlock() bool {
	switch ev.LimitKind() {
	case "body":
		return ev.Status == 413
	case "body_wait":
		return ev.Status == 408
	case "json_depth", "json_memory":
		return ev.Status == 400
	case "request_head":
		return true
	}
	return false
}

// chosenPartial: large app data passed with only its start checked, because
// the admin chose that for the address or host. The default of older versions
// ("legacy") does the same without anyone having chosen it.
func (ev Event) chosenPartial() bool {
	return ev.ContentClass == "structured" && ev.StructuredOversize == config.OversizePrefix && ev.Partial == PartialBody &&
		ev.LimitKind() == "body" && ev.LimitAction == "allowed_partial" && ev.ObservedBodyBytes > 0
}

// LimitOnly: a size, time or capacity limit stopped the request, and what was
// inspected held no attack.
func (ev Event) LimitOnly() bool {
	if ev.Uninspected() {
		return true
	}
	if ev.LimitKind() == "" {
		return false
	}
	size := ev.ByteBlock()
	return !slices.ContainsFunc(ev.Matches, func(m engine.Match) bool {
		// Below firstCRSRule: the plugin's own parser and limit rules. A mere
		// protocol finding (numeric host name) did not stop a request that was
		// refused for its size or for a pause.
		k := Category(m.RuleID)
		return m.RuleID >= firstCRSRule && k != "" && !(size && k == "Protocol violation")
	})
}

const firstCRSRule = 900000

// RuleBlock: the request also reached a size, field or sending limit, but the
// limit did not decide. The rules refused it (or would have) for what was
// found in the checked part, so it must not be explained as a size problem.
func (ev Event) RuleBlock() bool {
	if ev.Action != ActionBlocked && ev.Action != ActionWouldBlock {
		return false
	}
	switch ev.LimitKind() {
	case "body", "body_wait", "fields", "json_depth", "json_memory":
	default:
		return false
	}
	return !ev.LimitOnly() && !ev.ByteBlock() && !slices.ContainsFunc(ev.Matches, func(m engine.Match) bool { return config.IsFieldLimitRule(m.RuleID) })
}

// MixedAttack names the attack types that hit one and the same field, when
// there are several; nil otherwise. An app trips one type now and then, two
// at once in one field look like a real attack wherever the request came from.
func (ev Event) MixedAttack() []string {
	fields := map[string][]string{}
	var out []string
	for _, p := range DetectionParts(ev) {
		k := Category(p.RuleID)
		if p.Argument == "" || !attackType(p.RuleID) || slices.Contains(fields[p.Argument], k) {
			continue
		}
		fields[p.Argument] = append(fields[p.Argument], k)
		if l := fields[p.Argument]; len(l) > 1 && len(l) > len(out) {
			out = l
		}
	}
	out = slices.Clone(out)
	slices.Sort(out)
	return out
}

// Strong is an attack type that several rules agree on in one field.
type Strong struct {
	Type   string `json:"type"`
	Checks int    `json:"checks"`
}

// StrongAttack names the attack type several rules agree on in one and the
// same field; nil otherwise. A false alarm usually trips one or two rules,
// whoever sent it.
func (ev Event) StrongAttack() *Strong {
	type spot struct{ field, kind string }
	seen := map[spot][]int{}
	var out *Strong
	for _, p := range DetectionParts(ev) {
		k := spot{p.Argument, Category(p.RuleID)}
		if p.Argument == "" || !attackType(p.RuleID) || slices.Contains(seen[k], p.RuleID) {
			continue
		}
		seen[k] = append(seen[k], p.RuleID)
		need := 3
		if p.RuleID < 930000 {
			need = 2 // request smuggling and header injection: few rules, no app content
		}
		if n := len(seen[k]); n >= need && (out == nil || n > out.Checks) {
			out = &Strong{k.kind, n}
		}
	}
	return out
}

// attackType: the rule looks for an attack in a value. Format, method,
// scanner and multipart checks do not.
func attackType(rule int) bool {
	return rule >= 921000 && rule < 922000 || rule >= 930000 && rule < 935000 || rule >= 941000 && rule < 945000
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

// What a blocked or recorded request means for the admin.
const (
	MeansAttack = "attack" // a rule hit from outside
	MeansOwn    = "own"    // a rule hit from your own network: usually an app or a test
	MeansLimit  = "limit"  // a size, time or capacity limit, no attack found
)

// Meaning sorts the blocked and recorded requests; "" for all others. Every
// number, ranking and report uses this one sorting.
func (ev Event) Meaning() string {
	switch {
	case ev.Action != ActionBlocked && ev.Action != ActionWouldBlock:
		return ""
	case ev.LimitOnly():
		return MeansLimit
	case ev.Local():
		return MeansOwn
	}
	return MeansAttack
}

// PrivateIP reports an address in a private, loopback or link-local network.
func PrivateIP(ip string) bool {
	a, err := netip.ParseAddr(ip)
	a = a.Unmap()
	return err == nil && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast())
}

// Local says whether a request came from a private address. When the core's
// answer and the address the trusted proxy appended disagree (ClientIPClaimed
// is set), one of them was chosen by the client and the plugin cannot know
// which: the request counts as local only if both are. No marker means an
// older event whose stored address may be client-chosen.
func (ev Event) Local() bool {
	return ev.ClientIPChecked && PrivateIP(ev.ClientIP) && (ev.ClientIPClaimed == "" || PrivateIP(ev.ClientIPClaimed))
}
