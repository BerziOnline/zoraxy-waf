package coraza

import (
	"bytes"
	"slices"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/tidwall/gjson"

	"zoraxy-waf-plugin/internal/engine"
)

// Coraza unpacks JSON into one argument per value, each with its full path as
// the name ("json.panels.0.values.17"), and stops at eight times the size of
// the body. That ends the check of a small harmless chart early, with
// everything behind it unseen, while a body filled up with spaces may unpack
// to half a megabyte and outlast the time limit. So the plugin sets the limit:
// what the largest usual body holds as text, plus a name for every allowed
// field. That takes about twice as long as a full body of plain text.
const (
	jsonTextBytes = 64 << 10
	jsonNameBytes = 64
	jsonNamedPart = 2 << 10 // of a body that is refused anyway, for a named attack at its start
	corazaFactor  = 8       // flattenBytesFactor in Coraza's JSON body processor
	corazaDepth   = 1024    // its default SecRequestBodyJsonDepthLimit
)

func jsonBudget(size, maxFields int) int {
	text := max(size, jsonTextBytes)
	return min(text+jsonNameBytes*maxFields, corazaFactor*text) // never more than Coraza grants a full body
}

// jsonSize counts what Coraza unpacks a body to. It takes the same steps with
// the same parser (readItems in Coraza's JSON body processor), so that both
// agree on any input, also on a cut or malformed one that the parser reads in
// its own way. FuzzJSONLimit compares the two.
type jsonSize struct {
	fields, budget      int
	used, values, lists int
}

// jsonLimit names the limit that ends the check of body early, if any.
func jsonLimit(body []byte, maxFields, budget int) string {
	s := jsonSize{fields: maxFields, budget: budget}
	_, stop := s.add(gjson.ParseBytes(body), len("json"), corazaDepth)
	switch {
	case s.used > budget:
		return "json_memory"
	case stop, tooDeep(body, corazaDepth):
		return "json_depth"
	}
	return ""
}

// tooDeep counts brackets in the text, as Coraza does after unpacking
// (jsonNestingExceedsLimit): that also covers what unpacking never reached.
func tooDeep(body []byte, limit int) bool {
	depth, text, escaped := 0, false, false
	for _, c := range body {
		switch {
		case escaped:
			escaped = false
		case text:
			escaped = c == '\\'
			text = c != '"'
		case c == '"':
			text = true
		case c == '{', c == '[':
			if depth++; depth > limit {
				return true
			}
		case c == '}', c == ']':
			depth--
		}
	}
	return false
}

// add counts v, whose name is that long. stop: over the budget or too deep,
// Coraza ends there with an error. full: at the field limit, it skips the rest.
func (s *jsonSize) add(v gjson.Result, name, depth int) (full, stop bool) {
	if s.values >= s.fields {
		return true, false
	}
	if depth <= 0 {
		return false, true
	}
	items := 0
	v.ForEach(func(key, value gjson.Result) bool {
		if s.values >= s.fields {
			full = true
			return false
		}
		n := name + 1
		if key.Type == gjson.String {
			n += len(key.Str)
		} else {
			n += digits(int(key.Num))
			items++
		}
		switch value.Type {
		case gjson.JSON:
			var f bool
			f, stop = s.add(value, n, depth-1)
			full = full || f
			return !stop
		case gjson.String:
			n += len(value.Str)
		case gjson.Null:
		default:
			n += len(value.Raw)
		}
		s.used += n
		s.values++
		stop = s.used > s.budget
		return !stop
	})
	if items > 0 && !full && !stop { // a list adds its length under its own name
		if s.lists >= s.fields {
			return true, false
		}
		s.lists++
		s.used += name + digits(items)
		stop = s.used > s.budget
	}
	return full, stop
}

func digits(n int) int {
	d := 1
	for ; n > 9; n /= 10 {
		d++
	}
	return d
}

// readAsJSON: Coraza would unpack the body as JSON, for its Content-Type or
// because an exception says how to read it.
func readAsJSON(r *engine.Request, o engine.Options) bool {
	for _, x := range o.Exclusions {
		if ok, processor := protocolVariant(r, x); ok && processor != "" {
			return processor == "JSON"
		}
	}
	return slices.ContainsFunc(headerValues(r, "Content-Type"), func(ct string) bool { return engine.BodyProcessor(ct) == "JSON" })
}

var blanks = bytes.Repeat([]byte(" "), 16<<10)

// writeJSON hands a JSON body to Coraza. Spaces behind the document change
// nothing in it; they only raise Coraza's own limit to budget. A body with a
// limit that ends its check is refused in any case, and that must not take long:
// after three seconds Zoraxy forwards a request on its own. So Coraza gets only
// its start, enough to name an attack there.
func writeJSON(tx types.Transaction, body []byte, maxFields int) (it *types.Interruption, limit string, err error) {
	budget := jsonBudget(len(body), maxFields)
	if limit = jsonLimit(body, maxFields, budget); limit != "" {
		it, _, err = tx.WriteRequestBody(body[:min(len(body), jsonNamedPart)])
		return it, limit, err
	}
	if it, _, err = tx.WriteRequestBody(body); err != nil || it != nil {
		return it, "", err
	}
	for missing := budget/corazaFactor + 1 - len(body); missing > 0; missing -= len(blanks) {
		if it, _, err = tx.WriteRequestBody(blanks[:min(missing, len(blanks))]); err != nil || it != nil {
			return it, "", err
		}
	}
	return nil, "", nil
}
