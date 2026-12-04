// Package fieldscope owns the shared privacy and field-segment grammar.
// The Worker implements this contract against the same policy and golden vectors.
package fieldscope

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	contract "zoraxy-waf-plugin/community"
)

var ErrField = errors.New("This field name contains private data without a sufficiently narrow field scope.")
var policy struct {
	MaxSegment         int      `json:"max_segment"`
	TokenMinLength     int      `json:"token_min_length"`
	EntropyMinLength   int      `json:"entropy_min_length"`
	EntropyMinDistinct int      `json:"entropy_min_distinct"`
	Patterns           []string `json:"patterns"`
	ShortHexPattern    string   `json:"short_hex_pattern"`
	TokenPattern       string   `json:"token_pattern"`
}
var patterns []*regexp.Regexp
var shortHex, token *regexp.Regexp

func init() {
	if json.Unmarshal([]byte(contract.Policy), &policy) != nil || policy.MaxSegment < 1 {
		panic("invalid privacy policy")
	}
	for _, p := range policy.Patterns {
		patterns = append(patterns, regexp.MustCompile(p))
	}
	shortHex = regexp.MustCompile(policy.ShortHexPattern)
	token = regexp.MustCompile(policy.TokenPattern)
}
func PrivateComponent(s string) bool {
	if len(s) > policy.MaxSegment {
		return true
	}
	for _, rx := range patterns {
		if rx.MatchString(s) {
			return true
		}
	}
	if shortHex.MatchString(s) && strings.ContainsAny(s, "0123456789") && strings.ContainsAny(s, "abcdefABCDEF") {
		return true
	}
	if len(s) >= policy.TokenMinLength && token.MatchString(s) {
		lower, upper, padding := false, false, false
		for _, c := range s {
			lower = lower || c >= 'a' && c <= 'z'
			upper = upper || c >= 'A' && c <= 'Z'
			padding = padding || c == '='
		}
		if padding || lower && upper {
			return true
		}
	}
	if len(s) >= policy.EntropyMinLength {
		seen := map[rune]bool{}
		for _, c := range s {
			seen[c] = true
		}
		if len(seen) >= policy.EntropyMinDistinct {
			return true
		}
	}
	return false
}

var literal = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`)

// tokens retains separators: dots and balanced brackets are not interchangeable.
func tokens(s string) ([]string, []string, bool) {
	if s == "" || len(s) > 256 {
		return nil, nil, false
	}
	var parts, seps []string
	i := strings.IndexAny(s, ".[]")
	if i < 0 {
		i = len(s)
	}
	parts = append(parts, s[:i])
	seps = append(seps, "")
	for i < len(s) {
		sep := string(s[i])
		i++
		start := i
		for i < len(s) && !strings.ContainsRune(".[]", rune(s[i])) {
			i++
		}
		if start == i {
			return nil, nil, false
		}
		parts = append(parts, s[start:i])
		seps = append(seps, sep)
		if sep == "[" {
			if i == len(s) || s[i] != ']' {
				return nil, nil, false
			}
			i++
		} else if sep != "." {
			return nil, nil, false
		}
	}
	return parts, seps, parts[0] != ""
}
func join(parts, seps []string) string {
	var b strings.Builder
	for i, p := range parts {
		b.WriteString(seps[i])
		b.WriteString(p)
		if seps[i] == "[" {
			b.WriteByte(']')
		}
	}
	return b.String()
}

// Normalize never rewrites a saved exception; use only for NEW scopes and wire
// preparation. Private roots cannot be hidden. A placeholder needs a further
// literal anchor, so json.* or a[*] is refused; ordinary single fields stay exact.
func Normalize(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	parts, seps, ok := tokens(s)
	if !ok {
		return "", ErrField
	}
	if !literal.MatchString(parts[0]) || PrivateComponent(parts[0]) {
		return "", ErrField
	}
	anchor, wild := false, false
	for i := 1; i < len(parts); i++ {
		p := parts[i]
		if p == "*" || PrivateComponent(p) {
			parts[i] = "*"
			wild = true
		} else {
			if !literal.MatchString(p) {
				return "", ErrField
			}
			anchor = true
		}
	}
	if wild && !anchor {
		return "", ErrField
	}
	return join(parts, seps), nil
}
func Canonical(s string) bool { n, err := Normalize(s); return err == nil && n == s }

// KeyRegex uses one nonempty segment per placeholder and exact separators.
// Literal fields deliberately use Coraza's existing literal API unchanged.
func KeyRegex(s string) *regexp.Regexp {
	if !strings.Contains(s, "*") || !Canonical(s) {
		return nil
	}
	parts, seps, _ := tokens(s)
	for i, p := range parts {
		if p == "*" {
			parts[i] = `[^.\[\]]+`
		} else {
			parts[i] = regexp.QuoteMeta(p)
		}
		seps[i] = regexp.QuoteMeta(seps[i])
	}
	var b strings.Builder
	b.WriteByte('^')
	for i, p := range parts {
		b.WriteString(seps[i])
		b.WriteString(p)
		if seps[i] == `\[` {
			b.WriteString(`\]`)
		}
	}
	b.WriteByte('$')
	return regexp.MustCompile(b.String())
}
func Matches(pattern, field string) bool {
	if rx := KeyRegex(pattern); rx != nil {
		return rx.MatchString(field)
	}
	return pattern == field
}
