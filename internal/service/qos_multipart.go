package service

import (
	"bytes"
	"strings"
)

// cheapDisposition validates common MIME disposition without allocating.
func cheapDisposition(b []byte) (file, valid bool) {
	kind, b, _ := bytes.Cut(bytes.TrimSpace(b), []byte(";"))
	if !strings.EqualFold(string(bytes.TrimSpace(kind)), "form-data") {
		return false, false
	}
	named, filename := false, false
	for len(b) > 0 {
		b = bytes.TrimSpace(b)
		key, rest, ok := bytes.Cut(b, []byte("="))
		if !ok {
			return false, false
		}
		key = bytes.TrimSpace(key)
		rest = bytes.TrimSpace(rest)
		if bytes.IndexByte(key, '*') >= 0 {
			return false, false
		}
		var value []byte
		if len(rest) > 0 && rest[0] == '"' {
			rest = rest[1:]
			end := bytes.IndexByte(rest, '"')
			if end < 0 || bytes.ContainsAny(rest[:end], "\\\r\n") {
				return false, false
			}
			value = rest[:end]
			rest = bytes.TrimSpace(rest[end+1:])
			if len(rest) > 0 && rest[0] != ';' {
				return false, false
			}
			b = bytes.TrimPrefix(rest, []byte(";"))
		} else {
			value, b, _ = bytes.Cut(rest, []byte(";"))
			value = bytes.TrimSpace(value)
		}
		switch {
		case strings.EqualFold(string(key), "filename"):
			if filename {
				return false, false
			}
			filename = true
			file = len(value) > 0
		case strings.EqualFold(string(key), "name"):
			if named {
				return false, false
			}
			named = true
		}
	}
	return file, named
}
