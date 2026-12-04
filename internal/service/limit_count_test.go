package service

import (
	"testing"
	"zoraxy-waf-plugin/internal/wire"
)

func TestLimitInputCounts(t *testing.T) {
	for _, tc := range []struct {
		ct, body, query, class string
		url, fields            int
	}{
		{"application/json", `{"a":[1,2,null],"a":true,"z":{"b":"v"}}`, `a=1&a=2`, "structured", 2, 5},
		{"application/x-www-form-urlencoded", `a=1&a=2&b=3`, "", "structured", 0, 3},
		{"text/plain", "hello", "x=1", "structured", 1, 0},
		{"application/octet-stream", "binary", "", "upload", 0, 0},
		{"multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=x\r\n\r\na\r\n--b--\r\n", "", "structured", 0, 1},
		{"multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=x; filename=\"\"\r\n\r\na\r\n--b--\r\n", "", "upload", 0, 0},
		{"multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=x; filename=a.bin\r\n\r\na\r\n--b--\r\n", "", "upload", 0, 0},
	} {
		p := wire.InspectPayload{RequestURI: "/api?" + tc.query, Body: []byte(tc.body), Header: map[string][]string{"Content-Type": {tc.ct}, "Cookie": {"a=1;b=2"}, "X-Test": {"x"}}}
		got := countLimitInput(p)
		if got.URLFields != tc.url || got.BodyFields != tc.fields || got.ContentClass != tc.class {
			t.Errorf("%s: %+v", tc.ct, got)
		}
	}
}
