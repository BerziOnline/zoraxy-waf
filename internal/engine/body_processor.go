package engine

import "strings"

// BodyProcessor mirrors the embedded Coraza/CRS phase-one predicates, not MIME
// suffix heuristics. Unknown bodies can still be force-parsed by CRS in phase 2;
// callers must NOT infer cheap work from an empty processor. Ambiguous headers
// and scoped parser overrides must be treated conservatively by callers.
func BodyProcessor(ct string) string {
	ct = strings.TrimSpace(ct)
	if FoldPrefix(ct, "application/json") || jsonSubtype(ct) {
		return "JSON"
	}
	if FoldPrefix(ct, "application/xml") || FoldPrefix(ct, "application/soap+xml") || FoldPrefix(ct, "text/xml") {
		return "XML"
	}
	trimmed := strings.TrimSpace(ct)
	if FoldPrefix(trimmed, "application/x-www-form-urlencoded") {
		return "URLENCODED"
	}
	if FoldPrefix(trimmed, "multipart/form-data") {
		return "MULTIPART"
	}
	return ""
}
func FoldPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}
func jsonSubtype(ct string) bool {
	const p = "application/"
	if !FoldPrefix(ct, p) {
		return false
	}
	s := ct[len(p):]
	i := 0
	for i < len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			break
		}
		i++
	}
	return i > 0 && FoldPrefix(s[i:], "+json")
}
