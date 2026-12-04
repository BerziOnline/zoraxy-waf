package community

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

var errJSON = errors.New("invalid bounded JSON")

// Reject duplicate keys, unknown/case-aliased keys, null and excessive depth.
// RawMessage is used only for runtime profile Methods, whose own gate checks it.
func strictJSON(b []byte, out any, max int) error {
	if len(b) == 0 || len(b) > max || !utf8.Valid(b) {
		return errJSON
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := scanJSON(d, 0); err != nil {
		return errJSON
	}
	if _, err := d.Token(); err != io.EOF {
		return errJSON
	}
	var a any
	d = json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(&a) != nil {
		return errJSON
	}
	if !exactKeys(a, reflect.TypeOf(out).Elem()) {
		return errJSON
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return errJSON
	}
	return nil
}
func scanJSON(d *json.Decoder, depth int) error {
	if depth > 20 {
		return errJSON
	}
	t, err := d.Token()
	if err != nil || t == nil {
		return errJSON
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return e
			}
			s, ok := k.(string)
			if !ok || seen[s] {
				return errJSON
			}
			seen[s] = true
			if e = scanJSON(d, depth+1); e != nil {
				return e
			}
		}
	case '[':
		for d.More() {
			if e := scanJSON(d, depth+1); e != nil {
				return e
			}
		}
	default:
		return errJSON
	}
	_, err = d.Token()
	return err
}
func exactKeys(a any, t reflect.Type) bool {
	if t == reflect.TypeOf(json.RawMessage{}) {
		return true
	}
	if t.Kind() == reflect.Pointer {
		return exactKeys(a, t.Elem())
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := a.(map[string]any)
		if !ok {
			return false
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			tag := strings.Split(f.Tag.Get("json"), ",")[0]
			if tag == "" {
				tag = f.Name
			}
			fields[tag] = f.Type
		}
		for k, v := range m {
			ft, ok := fields[k]
			if !ok || !exactKeys(v, ft) {
				return false
			}
		}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return true
		}
		ar, ok := a.([]any)
		if !ok {
			return false
		}
		for _, v := range ar {
			if !exactKeys(v, t.Elem()) {
				return false
			}
		}
	case reflect.Map:
		m, ok := a.(map[string]any)
		if !ok {
			return false
		}
		for _, v := range m {
			if !exactKeys(v, t.Elem()) {
				return false
			}
		}
	}
	return true
}
