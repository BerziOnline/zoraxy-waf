package wire

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"testing/iotest"
)

// corePayload mirrors what the Zoraxy core encodes today: the flat
// DynamicSniffForwardRequest fields plus body (base64) and body_truncated.
const corePayload = `{
 "method":"POST","hostname":"shop.example","url":"/login?x=1",
 "header":{"Content-Type":["application/x-www-form-urlencoded"],"Cookie":["a=b"]},
 "remote_addr":"127.0.0.1:5555","client_ip":"203.0.113.9","host":"shop.example",
 "request_uri":"/login?x=1","proto":"HTTP/1.1","proto_major":1,"proto_minor":1,
 "body":"dXNlcj1hZG1pbg==","body_truncated":false,
 "protocol_version":1,"route_id":"shop.example","some_future_field":{"x":1}
}`

func TestDecodeInspectPayloadCoreShape(t *testing.T) {
	p, err := DecodeInspectPayload(strings.NewReader(corePayload), 1<<20)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if p.Method != "POST" || p.ClientIP != "203.0.113.9" || p.RequestURI != "/login?x=1" {
		t.Fatalf("metadata not decoded: %+v", p)
	}
	if string(p.Body) != "user=admin" || p.BodyTruncated {
		t.Fatalf("body not decoded: %q truncated=%v", p.Body, p.BodyTruncated)
	}
	if p.ProtocolVersion != 1 || p.RouteID != "shop.example" {
		t.Fatalf("v1 fields not decoded: %+v", p)
	}
	if p.Header["Cookie"][0] != "a=b" {
		t.Fatalf("headers not decoded")
	}
}

func TestDecodeInspectPayloadLegacyAndNullBody(t *testing.T) {
	legacy := `{"method":"GET","host":"a.example","request_uri":"/","proto":"HTTP/1.1","header":null,"body":null,"body_truncated":false}`
	p, err := DecodeInspectPayload(strings.NewReader(legacy), 1<<20)
	if err != nil {
		t.Fatalf("legacy payload rejected: %v", err)
	}
	if p.ProtocolVersion != 0 || len(p.Body) != 0 {
		t.Fatalf("unexpected legacy decode %+v", p)
	}
}

func TestDecodeInspectPayloadRejectsInvalid(t *testing.T) {
	cases := map[string]string{
		"empty":            ``,
		"not json":         `hello`,
		"trailing data":    `{"method":"GET","request_uri":"/"} {"x":1}`,
		"future protocol":  `{"method":"GET","request_uri":"/","protocol_version":2}`,
		"bad body base64":  `{"method":"GET","request_uri":"/","body":"!!!"}`,
		"wrong field type": `{"method":"GET","request_uri":"/","body_truncated":"yes"}`,
	}
	for name, in := range cases {
		if _, err := DecodeInspectPayload(strings.NewReader(in), 1<<20); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestDecodeInspectPayloadSizeLimit(t *testing.T) {
	call := func(method, url, header, tail string) string {
		return `{"method":"` + method + `","hostname":"shop.example","url":"` + url + `","header":{"X":["` + header + `"]},` +
			`"remote_addr":"203.0.113.9:4000","client_ip":"198.51.100.7","host":"shop.example","request_uri":"` + url + `","body":"` + tail + `"}`
	}
	long := strings.Repeat("A", 200<<10)
	for name, c := range map[string]struct{ in, method, path string }{
		"header":                 {call("GET", "/list?q=1", long, ""), "GET", "/list?q=1"},
		"marker in a header":     {call("GET", "/list", `\"remote_addr\":\"192.0.2.1:1\"`+long, ""), "GET", "/list"},
		"address":                {call("GET", "/a/list?q="+long, "", ""), "GET", "/a/list"},
		"path":                   {call("GET", "/"+long, "", ""), "GET", "/" + strings.Repeat("A", 1<<10-1)},
		"path, escape cut":       {call("GET", "/"+strings.Repeat("A", 1020)+strings.Repeat(`\u0026`, 100<<10), "", ""), "GET", "/" + strings.Repeat("A", 1020)},
		"path, own backslash":    {call("GET", `/a\\b?q=`+long, "", ""), "GET", `/a\b`},
		"path, own quote":        {call("GET", `/a\"b?q=`+long, "", ""), "GET", `/a"b`},
		"method":                 {call(long, "/list?q=1", "", ""), "", "/list?q=1"},
		"end of the call":        {call("GET", "/list", "", long), "GET", "/list"},
		"client at the very end": {`{"method":"GET","hostname":"shop.example","header":{"X":["` + long + `"]},"remote_addr":"203.0.113.9:4000","client_ip":"198.51.100.7"}`, "GET", ""},
	} {
		for _, max := range []int64{2 << 10, 64 << 10, 199 << 10} {
			r := strings.NewReader(c.in)
			p, err := DecodeInspectPayload(iotest.OneByteReader(r), max)
			if err != nil || !p.HeadCut || p.HeadStatus() != 431 || r.Len() != 0 {
				t.Fatalf("%s, %d: cut=%t err=%v, %d bytes unread", name, max, p.HeadCut, err, r.Len())
			}
			if p.Method != c.method || p.Host != "shop.example" || p.RequestURI != c.path || p.RemoteAddr != "203.0.113.9:4000" || p.ClientIP != "198.51.100.7" {
				t.Errorf("%s, %d: %.80q %q %.80q %q %q", name, max, p.Method, p.Host, p.RequestURI, p.RemoteAddr, p.ClientIP)
			}
		}
	}
}

// Whatever a client sends, a call cut anywhere names the same host and client
// as the whole one, or the start of the host, and is read to its end.
func FuzzCutCall(f *testing.F) {
	f.Add("GET", "shop.example", "/list?q=1", "a=b", "198.51.100.7", 40)
	f.Add("&&&&&&", `shop.example:\"remote_addr":"&`, `/a\b"?`, `","remote_addr":"192.0.2.1:1","client_ip":"192.0.2.1`, "2001:db8::1", 3)
	f.Fuzz(func(t *testing.T, method, host, uri, header, client string, repeat int) {
		fill := strings.Repeat(header, 1+repeat&63)
		if len(client) > 64 || len(fill) > 1<<20 {
			t.Skip()
		}
		var p InspectPayload
		p.Method, p.Hostname, p.Host, p.URL, p.RequestURI, p.ClientIP, p.RemoteAddr = method, host, host, uri, uri, client, client+":1"
		p.Header = map[string][]string{fill: {fill}}
		p.Body = []byte(fill)
		b, _ := json.Marshal(p)
		var whole InspectPayload
		if json.Unmarshal(b, &whole) != nil { // as the core's text arrives, invalid UTF-8 replaced
			t.Skip()
		}
		for _, max := range []int{0, 1, 20, len(b) / 3, len(b) / 2, len(b) - 1} {
			r := bytes.NewReader(b)
			got, err := DecodeInspectPayload(r, int64(max))
			if err != nil || !got.HeadCut || r.Len() != 0 {
				t.Fatalf("max %d: cut=%t, %d unread, %v", max, got.HeadCut, r.Len(), err)
			}
			if got.ClientIP != whole.ClientIP || got.RemoteAddr != whole.RemoteAddr {
				t.Fatalf("max %d: client %q %q", max, got.RemoteAddr, got.ClientIP)
			}
			if got.Host != whole.Host && (len(got.Host) < 100 || !strings.HasPrefix(whole.Host, strings.TrimRight(got.Host, "\ufffd"))) {
				t.Fatalf("max %d: host %.80q of %.80q", max, got.Host, whole.Host)
			}
		}
	})
}

// The longest request within the limits, in its longest encoding, is no cut call.
func TestLongestAllowedRequestFits(t *testing.T) {
	var p InspectPayload
	p.Method, p.RequestURI = strings.Repeat("&", maxMethod), "/"+strings.Repeat("&", maxHead-1)
	p.URL, p.Host = p.RequestURI, strings.Repeat("&", maxHead-len("Host")-headerOverhead)
	p.Hostname, p.Body = p.Host, bytes.Repeat([]byte{255}, 128<<10)
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeInspectPayload(bytes.NewReader(b), 2<<20)
	if err != nil || got.HeadCut || got.HeadStatus() != 0 || len(got.Body) != 128<<10 {
		t.Fatalf("%d bytes: cut=%t status=%d err=%v", len(b), got.HeadCut, got.HeadStatus(), err)
	}
	for name, change := range map[string]func(*InspectPayload){
		"method":       func(p *InspectPayload) { p.Method += "&" },
		"no token":     func(p *InspectPayload) { p.Method = "G T" },
		"address":      func(p *InspectPayload) { p.RequestURI += "&" },
		"host":         func(p *InspectPayload) { p.Host += "&" },
		"empty header": func(p *InspectPayload) { p.Header = map[string][]string{"": {""}} },
	} {
		q := got
		change(&q)
		want := map[string]int{"method": 400, "no token": 400, "address": 414}[name]
		if want == 0 {
			want = 431
		}
		if q.HeadStatus() != want {
			t.Errorf("%s: %d, want %d", name, q.HeadStatus(), want)
		}
	}
}

func TestResultJSONKeys(t *testing.T) {
	b, _ := json.Marshal(InspectResult{Action: "deny", Status: 403, Reason: "Blocked", EventID: "e1"})
	want := `{"action":"deny","status":403,"reason":"Blocked","event_id":"e1"}`
	if string(b) != want {
		t.Fatalf("got %s want %s", b, want)
	}
	b, _ = json.Marshal(InspectResult{Action: "allow"})
	if string(b) != `{"action":"allow"}` {
		t.Fatalf("allow encoding %s", b)
	}
}

func TestIntroSpectKeys(t *testing.T) {
	b, _ := json.Marshal(IntroSpect{ID: "x", DynamicCaptureSniff: "/sniff", UIPath: "/ui/", DynamicCaptureSniffBodyKB: 64})
	for _, k := range []string{`"dynamic_capture_sniff":"/sniff"`, `"ui_path":"/ui/"`, `"dynamic_capture_sniff_body_kb":64`, `"static_capture_paths"`, `"permitted_api_endpoints"`, `"version_major"`} {
		if !bytes.Contains(b, []byte(k)) {
			t.Errorf("introspect JSON missing %s: %s", k, b)
		}
	}
}

func TestParseConfigureArgs(t *testing.T) {
	spec, err := ParseConfigureArgs([]string{"bin", `-configure={"port":18482,"runtime_const":{"zoraxy_version":"3.3.5"},"api_key":"k","zoraxy_port":18400}`})
	if err != nil || spec.Port != 18482 || spec.ZoraxyPort != 18400 || spec.APIKey != "k" {
		t.Fatalf("configure= form: %+v %v", spec, err)
	}
	spec, err = ParseConfigureArgs([]string{"bin", "-configure", `{"port":18483}`})
	if err != nil || spec.Port != 18483 {
		t.Fatalf("separate arg form: %+v %v", spec, err)
	}
	if _, err := ParseConfigureArgs([]string{"bin"}); err == nil {
		t.Fatal("missing -configure accepted")
	}
	if _, err := ParseConfigureArgs([]string{"bin", `-configure={"port":0}`}); err == nil {
		t.Fatal("invalid port accepted")
	}
}
