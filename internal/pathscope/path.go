// Package pathscope matches exception paths without decoding or normalizing them.
// Callers supply the same path used by the existing inspection pipeline.
package pathscope

import "strings"

// IDLike is shared with learning. A final ID may be grouped, but a saved
// exception must keep it literal: a terminal star matches a prefix.
func IDLike(seg string) bool {
	digits, letters := 0, 0
	for _, c := range seg {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letters++
		case c == '-' || c == '_':
		default:
			return false
		}
	}
	if letters == 0 {
		return digits > 0
	}
	if len(seg) >= 16 {
		return digits > 0 || len(seg) >= 24
	}
	return len(seg) >= 8 && digits >= 2
}

// Valid accepts whole-segment interior placeholders. A terminal star retains
// the historical prefix syntax, including attached stars such as /download*.
func Valid(p string) bool {
	if !strings.HasPrefix(p, "/") || len(p) > 1024 || strings.ContainsAny(p, " ?#\r\n") {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 32 || p[i] == 127 {
			return false
		}
	}
	// Preserve every formerly valid terminal prefix, including /download*.
	if strings.HasSuffix(p, "*") && strings.Count(p, "*") == 1 {
		return true
	}
	for _, s := range strings.Split(p, "/") {
		if strings.Contains(s, "*") && s != "*" {
			return false
		}
	}
	return true
}

// Match is a single linear scan, not a regular expression. Literal metacharacters
// have no special meaning; an interior star consumes exactly one nonempty segment.
// No allocations, backtracking, normalization or query stripping occur here.
func Match(pattern, path string) bool {
	for {
		i := strings.IndexByte(pattern, '*')
		if i < 0 {
			return pattern == path
		}
		if !strings.HasPrefix(path, pattern[:i]) {
			return false
		}
		path = path[i:]
		if i == len(pattern)-1 {
			return true
		}
		if i == 0 || pattern[i-1] != '/' || pattern[i+1] != '/' {
			return false
		}
		j := strings.IndexByte(path, '/')
		if j <= 0 || !SafeSegment(path[:j]) {
			return false
		}
		pattern = pattern[i+1:]
		path = path[j:]
	}
}

// SafeSegment refuses ambiguous raw segments for interior placeholders only.
// Exact paths and terminal prefixes deliberately retain their legacy semantics.
func SafeSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for i := 0; i+2 < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		a, b := s[i+1], s[i+2]|0x20
		if a == '2' && (b == 'f' || b == 'e') || a == '5' && b == 'c' {
			return false
		}
	}
	return true
}

// Covers tests containment of a learned pattern, whose stars denote ONE segment
// even at the end, in an exception pattern (whose terminal star is a prefix).
func Covers(exception, finding string) bool {
	a, b := strings.Split(exception, "/"), strings.Split(finding, "/")
	for i, s := range a {
		if i >= len(b) {
			return false
		}
		if i == len(a)-1 && strings.HasSuffix(s, "*") {
			prefix := strings.TrimSuffix(s, "*")
			return prefix == "" || b[i] != "*" && strings.HasPrefix(b[i], prefix)
		}
		if s == "*" {
			if b[i] != "*" && !SafeSegment(b[i]) {
				return false
			}
			continue
		}
		if b[i] == "*" || b[i] != s {
			return false
		}
	}
	return len(a) == len(b)
}
