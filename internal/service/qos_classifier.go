package service

import (
	"bytes"
	"strings"
	"zoraxy-waf-plugin/internal/admission"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/wire"
)

// classifyQoS is a bounded allocation-free scan. It does not decode or retain
// values and is not a security verdict. The engine always inspects admitted
// requests. Stop immediately at either budget; file payloads are only scanned
// for multipart boundaries, never charged as inspected text.
func classifyQoS(p wire.InspectPayload, maxFields, maxText int) admission.Lane {
	if len(p.RequestURI) > maxText {
		return admission.Heavy
	}
	text := len(p.RequestURI)
	fields := 0
	_, q, _ := strings.Cut(p.RequestURI, "?")
	for q != "" {
		part, rest, _ := strings.Cut(q, "&")
		q = rest
		if part != "" {
			fields++
			if fields > maxFields {
				return admission.Heavy
			}
		}
	}
	headerBytes, headerLines := 0, 0
	for k, vs := range p.Header {
		if len(vs) == 0 {
			headerBytes += len(k)
			headerLines++
		}
		for _, v := range vs {
			headerBytes += len(k) + len(v)
			headerLines++
			if headerBytes > 16*1024 || headerLines > 64 {
				return admission.Heavy
			}
		}
		if headerBytes > 16*1024 || headerLines > 64 {
			return admission.Heavy
		}
		if strings.EqualFold(k, "Cookie") {
			for _, v := range vs {
				text += len(v)
				if text > maxText {
					return admission.Heavy
				}
				for v != "" {
					part, rest, _ := strings.Cut(v, ";")
					v = rest
					if strings.TrimSpace(part) != "" {
						fields++
						if fields > maxFields {
							return admission.Heavy
						}
					}
				}
			}
		}
	}
	if len(p.Body) == 0 && !p.BodyTruncated {
		return admission.Light
	} // no body processor work: "none"
	ct, ambiguous := limitContentType(p.Header)
	if ambiguous {
		return admission.Heavy
	}
	processor := engine.BodyProcessor(ct)
	if processor == "MULTIPART" {
		if multipartCheap(p.Body, ct, p.BodyTruncated, &fields, &text, maxFields, maxText) {
			return admission.Light
		}
		return admission.Heavy
	}
	// Unknown and XML processors are not positively recognised cheap work.
	if processor != "JSON" && processor != "URLENCODED" {
		return admission.Heavy
	}
	text += len(p.Body)
	if text > maxText {
		return admission.Heavy
	}
	if processor == "URLENCODED" {
		in := false
		for _, c := range p.Body {
			if c == '&' {
				in = false
			} else if !in {
				fields++
				if fields > maxFields {
					return admission.Heavy
				}
				in = true
			}
		}
	} else {
		b := p.Body
		depth := 0
		for i := 0; i < len(b); {
			switch b[i] {
			case ' ', '\t', '\r', '\n', ':', ',':
				i++
			case '{', '[':
				depth++
				if depth > 64 {
					return admission.Heavy
				}
				i++
			case '}', ']':
				depth--
				if depth < 0 {
					return admission.Heavy
				}
				i++
			case '"':
				i++
				closed := false
				for i < len(b) {
					c := b[i]
					i++
					if c == '\\' {
						if i == len(b) {
							return admission.Heavy
						}
						i++
					} else if c == '"' {
						closed = true
						break
					}
				}
				if !closed {
					return admission.Heavy
				}
				for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n') {
					i++
				}
				if i == len(b) || b[i] != ':' {
					fields++
					if fields > maxFields {
						return admission.Heavy
					}
				}
			default:
				fields++
				if fields > maxFields {
					return admission.Heavy
				}
				for i < len(b) && b[i] != ',' && b[i] != ']' && b[i] != '}' && b[i] != ' ' && b[i] != '\r' && b[i] != '\n' && b[i] != '\t' {
					i++
				}
			}
		}
	}
	return admission.Light
}

// parameter is deliberately strict. Escapes, duplicates, RFC2231 continuations
// and malformed multipart metadata go to heavy rather than guessing cheaply.
func parameter(s, name string) (value string, found, valid bool) {
	_, s, _ = strings.Cut(s, ";")
	valid = true
	for s != "" {
		s = strings.TrimSpace(s)
		key, rest, ok := strings.Cut(s, "=")
		if !ok {
			return "", false, false
		}
		key = strings.TrimSpace(key)
		rest = strings.TrimSpace(rest)
		var v string
		if strings.HasPrefix(rest, "\"") {
			rest = rest[1:]
			end := strings.IndexByte(rest, '"')
			if end < 0 {
				return "", false, false
			}
			v = rest[:end]
			if strings.ContainsAny(v, "\\\r\n") {
				return "", false, false
			}
			rest = strings.TrimSpace(rest[end+1:])
			if rest != "" && !strings.HasPrefix(rest, ";") {
				return "", false, false
			}
			s = strings.TrimPrefix(rest, ";")
		} else {
			v, s, _ = strings.Cut(rest, ";")
			v = strings.TrimSpace(v)
		}
		if strings.EqualFold(key, name) {
			if found {
				return "", false, false
			}
			value, found = v, true
		}
		if strings.Contains(key, "*") {
			return "", false, false
		}
	}
	return
}
func multipartCheap(b []byte, ct string, truncated bool, fields, text *int, maxFields, maxText int) bool {
	boundary, found, valid := parameter(ct, "boundary")
	if !valid || !found || len(boundary) == 0 || len(boundary) > 70 {
		return false
	}
	if !bytes.HasPrefix(b, []byte("--")) || !bytes.HasPrefix(b[2:], []byte(boundary)) {
		return false
	}
	b = b[2+len(boundary):]
	for {
		if bytes.HasPrefix(b, []byte("--")) {
			return true
		}
		if !bytes.HasPrefix(b, []byte("\r\n")) {
			return false
		}
		b = b[2:]
		// Header scan bounded by the remaining text budget; no unbounded MIME parser.
		maxHeader := min(len(b), maxText-*text+1)
		end := bytes.Index(b[:maxHeader], []byte("\r\n\r\n"))
		if end < 0 {
			return false
		}
		// Conversion is stack-backed for small headers; avoid it altogether by using
		// byte slices converted only at non-escaping comparison/parameter call sites.
		header := b[:end]
		file, disposition := false, false
		for len(header) > 0 {
			line, rest, _ := bytes.Cut(header, []byte("\r\n"))
			header = rest
			key, value, ok := bytes.Cut(line, []byte(":"))
			if !ok {
				return false
			}
			if strings.EqualFold(string(key), "Content-Disposition") {
				if disposition {
					return false
				}
				disposition = true
				var ok bool
				file, ok = cheapDisposition(value)
				if !ok {
					return false
				}
			}
		}
		if !disposition {
			return false
		}
		// Part names and MIME metadata are inspected too; file content alone
		// is exempt. Charging metadata conservatively prevents a long filename
		// or field name from hiding expensive text in the short lane.
		*text += end + 4
		if *text > maxText {
			return false
		}
		b = b[end+4:]
		if !file {
			*fields++
			if *fields > maxFields {
				return false
			}
		}
		// Search only as far as the text budget for fields; file bytes do not count.
		search := b
		if !file {
			search = b[:min(len(b), maxText-*text+len(boundary)+7)]
		}
		next := -1
		offset := 0
		for offset < len(search) {
			i := bytes.Index(search[offset:], []byte("\r\n--"))
			if i < 0 {
				break
			}
			i += offset
			after := search[i+4:]
			if bytes.HasPrefix(after, []byte(boundary)) {
				suffix := after[len(boundary):]
				if bytes.HasPrefix(suffix, []byte("\r\n")) || bytes.HasPrefix(suffix, []byte("--")) {
					next = i
					break
				}
			}
			offset = i + 4
		}
		if next < 0 {
			if file {
				return truncated
			}
			*text += len(b)
			return false
		}
		if !file {
			*text += next
			if *text > maxText {
				return false
			}
		}
		b = b[next+4+len(boundary):]
	}
}
