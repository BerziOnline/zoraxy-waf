// Package limitstats holds bounded, memory-only evidence for inspection-limit
// proposals. It never changes policy. Snapshot.Since marks the beginning of
// this process's evidence; a restart resets observations and eviction counts.
package limitstats

import (
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"zoraxy-waf-plugin/internal/pathscope"
)

const (
	MaxHostLength         = 253
	MaxMethodLength       = 32
	MaxPathLength         = 2048
	MaxContentClassLength = 32
	MaxCount              = 1<<31 - 1
)

// ValidHost accepts a bounded canonical host (lowercase, without a port).
// Canonicalisation belongs to the caller; invalid names are never truncated
// into another host's key. IPv6 literals and internal underscore names fit.
func ValidHost(host string) bool {
	if len(host) == 0 || len(host) > MaxHostLength {
		return false
	}
	if strings.ContainsRune(host, ':') {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Zone() == "" && host == strings.ToLower(host)
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// ValidMethod accepts bounded uppercase method names, not a method wildcard.
func ValidMethod(method string) bool {
	if len(method) == 0 || len(method) > MaxMethodLength {
		return false
	}
	for _, c := range method {
		if !(c >= 'A' && c <= 'Z' || c == '-') {
			return false
		}
	}
	return true
}

// ValidPath validates an exact raw path or whole-segment {id} pattern. It
// accepts neither a query nor any wildcard other than {id}. No URL decoding,
// path cleaning, case folding or slash collapsing is performed.
func ValidPath(pattern string) bool {
	return !strings.ContainsAny(pattern, "?#") && validRawPath(pattern, true)
}

// AnyName stands for any one whole segment. Only an address the admin widened
// carries it; observed paths and proposals never do.
const AnyName = "{any}"

// ValidPattern accepts what ValidPath accepts plus one entire {any} segment,
// except as the first one: that would cover unrelated services.
func ValidPattern(pattern string) bool {
	switch strings.Count(pattern, AnyName) {
	case 0:
		return ValidPath(pattern)
	case 1:
	default:
		return false
	}
	segments := strings.Split(pattern, "/")
	for i, s := range segments {
		if s == AnyName {
			if i < 2 {
				return false
			}
			segments[i] = "{id}"
		}
	}
	return ValidPath(strings.Join(segments, "/"))
}

// Covers: every request path that other matches (an exact path or a pattern)
// is also matched by pattern.
func Covers(pattern, other string) bool {
	a, b := strings.Split(pattern, "/"), strings.Split(other, "/")
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] && !(a[i] == AnyName && pathscope.SafeSegment(b[i])) && !(a[i] == "{id}" && id(b[i])) {
			return false
		}
	}
	return true
}

func validRawPath(path string, placeholders bool) bool {
	if len(path) == 0 || len(path) > MaxPathLength || path[0] != '/' || strings.HasPrefix(path, "//") || !utf8.ValidString(path) {
		return false
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
		if segment == "{id}" && placeholders {
			continue
		}
		for i := 0; i < len(segment); i++ {
			c := segment[i]
			if c == '%' {
				if i+2 >= len(segment) || !hex(segment[i+1]) || !hex(segment[i+2]) {
					return false
				}
				i += 2
				continue
			}
			if c < 0x80 && !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~!$&'()+,;=:@", rune(c))) {
				return false
			}
		}
		for _, r := range segment {
			if unicode.IsControl(r) || unicode.IsSpace(r) || r == utf8.RuneError {
				return false
			}
		}
	}
	return true
}

// rawPath discards queries without parsing or decoding them. Invalid request
// targets return the empty string. The complete target is length bounded.
func rawPath(path string, placeholders bool) string {
	if len(path) > MaxPathLength || strings.ContainsRune(path, '#') || !utf8.ValidString(path) {
		return ""
	}
	for i := 0; i < len(path); i++ {
		if path[i] == '%' {
			if i+2 >= len(path) || !hex(path[i+1]) || !hex(path[i+2]) {
				return ""
			}
			i += 2
		}
	}
	for _, r := range path {
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == utf8.RuneError {
			return ""
		}
	}
	p, _, _ := strings.Cut(path, "?")
	if !validRawPath(p, placeholders) {
		return ""
	}
	return p
}

// Normalise replaces ONLY numeric, UUID, hex >=16 and base62 >=20 entire
// segments with {id}. Invalid input returns ""; queries are never retained.
// Existing valid placeholders are preserved so normalisation is idempotent.
func Normalise(path string) string {
	p := rawPath(path, true)
	if p == "" {
		return ""
	}
	segments := strings.Split(p, "/")
	for i, segment := range segments {
		if id(segment) {
			segments[i] = "{id}"
		}
	}
	// Every valid path starts with '/', so Split produced at least two
	// segments. Join therefore owns its buffer already; cloning it again
	// adds one allocation to every otherwise-allowed request.
	return strings.Join(segments, "/")
}

// Match compares raw path bytes exactly, except that entire {id} pattern
// segments match the same ID classes used by Normalise and entire {any}
// segments match one name. A literal {id} in a request is not an ID; an
// escaped ID is not decoded into one. A name with an encoded slash or dot
// never matches: the service may read it as another address.
func Match(pattern, path string) bool {
	if !ValidPattern(pattern) {
		return false
	}
	p := rawPath(path, false)
	if p == "" {
		return false
	}
	a, b := strings.Split(pattern, "/"), strings.Split(p, "/")
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		switch {
		case a[i] == "{id}":
			if !id(b[i]) {
				return false
			}
		case a[i] == AnyName:
			if !pathscope.SafeSegment(b[i]) {
				return false
			}
		case a[i] != b[i]:
			return false
		}
	}
	return true
}

func hex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
func id(s string) bool {
	if s == "" {
		return false
	}
	numeric, hexadecimal, base62 := true, true, true
	for i := 0; i < len(s); i++ {
		c := s[i]
		numeric = numeric && c >= '0' && c <= '9'
		hexadecimal = hexadecimal && hex(c)
		base62 = base62 && (c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z')
	}
	if numeric || len(s) >= 16 && hexadecimal || len(s) >= 20 && base62 {
		return true
	}
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
		} else if !hex(s[i]) {
			return false
		}
	}
	return true
}

// BoundedCount clamps untrusted request counters before retention or arithmetic.
func BoundedCount(n int) int { return min(max(n, 0), MaxCount) }
