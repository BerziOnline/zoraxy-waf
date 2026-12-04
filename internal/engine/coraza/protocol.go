package coraza

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/protocolscope"
)

func headerValues(r *engine.Request, name string) []string {
	var out []string
	for k, v := range r.Header {
		if strings.EqualFold(k, name) {
			out = append(out, v...)
		}
	}
	return out
}

// protocolVariant never trusts a declared empty body over the captured bytes.
// Ambiguous/multiple headers and truncated capture retain all original rules.
func protocolVariant(r *engine.Request, x engine.Exclusion) (bool, string) {
	if x.AllRules || !protocolscope.Valid(x.RuleID, x.Argument, x.Protocol, x.MediaType) {
		return false, ""
	}
	switch x.Protocol {
	case "empty-body":
		lengths := headerValues(r, "Content-Length")
		return len(r.Body) == 0 && !r.BodyTruncated && len(headerValues(r, "Transfer-Encoding")) == 0 && (len(lengths) == 0 || len(lengths) == 1 && strings.TrimSpace(lengths[0]) == "0"), ""
	case "body-form":
		if r.BodyTruncated || len(r.Body) > MaxBody || len(headerValues(r, "Content-Type")) > 1 || !completeFraming(r) {
			return false, ""
		}
		if len(r.Body) == 0 {
			return true, ""
		}
		// A bounded syntax check, not a second decoded object tree. Coraza still
		// enforces its parser, depth, argument and inspection limits afterwards.
		b := bytes.TrimLeft(r.Body, " 	\r\n")
		if len(b) > 0 && (b[0] == '{' || b[0] == '[') && utf8.Valid(b) && json.Valid(b) {
			return true, "JSON"
		}
		if strictForm(r.Body) {
			return true, "URLENCODED"
		}
	}
	return false, ""
}

func completeFraming(r *engine.Request) bool {
	cl, te := headerValues(r, "Content-Length"), headerValues(r, "Transfer-Encoding")
	if len(cl) > 1 || len(te) > 1 || len(cl) > 0 && len(te) > 0 {
		return false
	}
	if len(te) == 1 && !strings.EqualFold(strings.TrimSpace(te[0]), "chunked") {
		return false
	}
	if len(cl) == 1 {
		v := strings.TrimSpace(cl[0])
		if v == "" {
			return false
		}
		for _, c := range v {
			if c < '0' || c > '9' {
				return false
			}
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n != uint64(len(r.Body)) {
			return false
		}
	}
	return true
}

// Strict form grammar: nonempty encoded name '=' encoded value, joined by '&'.
// Only form-safe ASCII and complete percent escapes; no permissive ParseQuery
// fallback that might accept arbitrary prose or partially malformed pairs.
func strictForm(b []byte) bool {
	name, equal := 0, false
	hex := func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case c == '&':
			if !equal {
				return false
			}
			name, equal = 0, false
		case c == '=':
			if equal || name == 0 {
				return false
			}
			equal = true
		case c == '%':
			if i+2 >= len(b) || !hex(b[i+1]) || !hex(b[i+2]) {
				return false
			}
			i += 2
			if !equal {
				name++
			}
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("*-._+", rune(c)):
			if !equal {
				name++
			}
		default:
			return false
		}
	}
	return equal
}
