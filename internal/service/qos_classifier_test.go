package service

import (
	"fmt"
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/admission"
	"zoraxy-waf-plugin/internal/wire"
)

func TestQoSClassifier(t *testing.T) {
	jsonFields := func(n int) string {
		var b strings.Builder
		b.WriteByte('[')
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteByte('1')
		}
		b.WriteByte(']')
		return b.String()
	}
	photo := func(n int, cut bool) string {
		s := "--b\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"image.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n" + strings.Repeat("x", n)
		if !cut {
			s += "\r\n--b--\r\n"
		}
		return s
	}
	for _, tc := range []struct {
		name, ct, body, uri, cookie string
		heavy, cut                  bool
	}{
		{name: "empty"},
		{name: "64 leaves", ct: "application/json", body: jsonFields(64)},
		{name: "65 leaves", ct: "application/json", body: jsonFields(65), heavy: true},
		{name: "json prefix", ct: "application/jsonx", body: jsonFields(65), heavy: true},
		{name: "1x8KiB", ct: "application/json", body: `{"a":"` + strings.Repeat("x", 8192) + `"}`, heavy: true},
		{name: "64x1KiB", ct: "application/json", body: `["` + strings.Repeat(strings.Repeat("x", 1024)+`","`, 63) + strings.Repeat("x", 1024) + `"]`, heavy: true},
		{name: "cookies", cookie: strings.Repeat("a=1;", 1000), heavy: true},
		{name: "60KiB path", uri: "/" + strings.Repeat("x", 60<<10), heavy: true},
		{name: "combined fields", ct: "application/json", body: jsonFields(63), uri: "/?q=1", cookie: "a=1", heavy: true},
		{name: "combined bytes", ct: "application/json", body: `{"a":"` + strings.Repeat("x", 3000) + `"}`, uri: "/" + strings.Repeat("x", 1100), heavy: true},
		{name: "XML", ct: "application/xml", body: "<a>1</a>", heavy: true},
		{name: "unknown", ct: "x/unknown", body: strings.Repeat("a", 5000), heavy: true},
		{name: "form64", ct: "application/x-www-form-urlencoded", body: strings.Repeat("a=1&", 64)},
		{name: "form65", ct: "application/x-www-form-urlencodedx", body: strings.Repeat("a=1&", 65), heavy: true},
		{name: "multipart text", ct: "multipart/form-data; boundary=b", body: "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n" + strings.Repeat("x", 5000) + "\r\n--b--\r\n", heavy: true},
		{name: "photo64", ct: "multipart/form-data; boundary=b", body: photo(64<<10, false)},
		{name: "photo128", ct: "multipart/form-data; boundary=b", body: photo(128<<10, false)},
		{name: "photo64 cut", ct: "multipart/form-data; boundary=b", body: photo(64<<10, true), cut: true},
		{name: "photo128 cut", ct: "multipart/form-data; boundary=b", body: photo(128<<10, true), cut: true},
		{name: "multipart malformed", ct: "multipart/form-data; boundary=b", body: "--b\r\nnope", heavy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := wire.InspectPayload{RequestURI: tc.uri, Body: []byte(tc.body), BodyTruncated: tc.cut, Header: map[string][]string{"Content-Type": {tc.ct}, "Cookie": {tc.cookie}}}
			want := admission.Light
			if tc.heavy {
				want = admission.Heavy
			}
			if got := classifyQoS(p, 64, 4096); got != want {
				t.Fatalf("got %s want %s", got, want)
			}
			if n := testing.AllocsPerRun(100, func() { classifyQoS(p, 64, 4096) }); n != 0 {
				t.Fatalf("allocs %v", n)
			}
		})
	}
	for _, n := range []int{1400, 2000} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			p := wire.InspectPayload{Body: []byte(jsonFields(n)), Header: map[string][]string{"Content-Type": {"application/json"}}}
			if classifyQoS(p, 64, 4096) != admission.Heavy {
				t.Fatal("dense delivery classified light")
			}
		})
	}
	p := wire.InspectPayload{Body: []byte(`{}`), Header: map[string][]string{"Content-Type": {"application/json"}, "content-type": {"text/plain"}}}
	if classifyQoS(p, 64, 4096) != admission.Heavy {
		t.Fatal("ambiguous type")
	}
}
