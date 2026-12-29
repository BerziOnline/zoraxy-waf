package service

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

// tooLongHeads are requests whose address, method or headers are too long to
// check. Zoraxy forwards a request on any answer but "deny", so an error page
// for the sniff call would let them pass without any check.
func tooLongHeads() map[string]struct {
	p      wire.InspectPayload
	status string
} {
	type c = struct {
		p      wire.InspectPayload
		status string
	}
	header := func(name, value string) payloadOpt {
		return func(p *wire.InspectPayload) { p.Header[name] = []string{value} }
	}
	attack := "/list?id=" + strings.ReplaceAll(jsonSQLi, " ", "+")
	return map[string]c{
		"long address":            {payload("GET", attack+"&fill="+strings.Repeat("a", 32<<10), ""), "414"},
		"address beyond the call": {payload("GET", attack+"&fill="+strings.Repeat("&", 500<<10), ""), "431"},
		"long method":             {payload(strings.Repeat("A", 33), attack, ""), "400"},
		"method beyond the call":  {payload(strings.Repeat("&", 500<<10), attack, ""), "431"},
		"long header":             {payload("GET", attack, "", header("X-Fill", strings.Repeat("a", 32<<10))), "431"},
		"header beyond the call":  {payload("GET", attack, "", header("X-Fill", strings.Repeat("<", 500<<10))), "431"},
		"long host":               {payload("GET", attack, "", func(p *wire.InspectPayload) { p.Host = "shop.example:" + strings.Repeat("1", 32<<10) }), "431"},
		"many headers": {payload("GET", attack, "", func(p *wire.InspectPayload) {
			for i := range 260 {
				p.Header["X-Fill-"+strings.Repeat("b", i%40)+string(rune('a'+i%26))] = []string{strings.Repeat("c", 200)}
			}
		}), "431"},
	}
}

func TestTooLongRequestHeadIsRefused(t *testing.T) {
	for _, closed := range []bool{false, true} {
		s := newSvc(t, Options{MaintenanceEvery: -1})
		setMode(t, s, config.ModeLearn, func(c *config.Config) {
			c.FailClosed = closed
			c.Hosts["shop.example"] = config.HostOverride{Mode: config.ModeBlock}
		})
		for name, c := range tooLongHeads() {
			code, h := postSniff(t, s, c.p)
			if code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != c.status || h.Get("X-Zoraxy-Deny-Reason") != "waf-request-head" {
				t.Errorf("fail_closed=%t, %s: %d %v", closed, name, code, h)
				continue
			}
			ev := s.Events().List(events.Filter{Limit: 1})[0]
			if ev.Host != "shop.example" || ev.ClientIP != "203.0.113.10" || ev.Path != "/list" {
				t.Errorf("%s: %q %q %.40q", name, ev.Host, ev.ClientIP, ev.Path)
			}
			if ev.Action != events.ActionBlocked || ev.InspectionLimit != "request_head" || !ev.LimitOnly() || ev.Meaning() != events.MeansLimit || len(ev.Path) > 4096 || len(ev.Method) > 64 {
				t.Errorf("%s: event %+v", name, ev)
			}
			if !strings.Contains(ev.LimitExplanation(), "too long to check") {
				t.Errorf("%s: %q", name, ev.LimitExplanation())
			}
			b, _ := json.Marshal(c.p)
			req, rec := httptest.NewRequest("POST", "http://127.0.0.1:18482/inspect", bytes.NewReader(b)), httptest.NewRecorder()
			s.IPCHandler().ServeHTTP(rec, req)
			if !strings.Contains(rec.Body.String(), `"action":"deny","status":`+c.status) {
				t.Errorf("%s, /inspect: %d %s", name, rec.Code, rec.Body)
			}
		}
	}
}

// Learning and report hosts block nothing, switched-off hosts are not looked at.
func TestTooLongRequestHeadWithoutBlocking(t *testing.T) {
	for _, mode := range []string{config.ModeLearn, config.ModeReport, config.ModeOff} {
		s := newSvc(t, Options{MaintenanceEvery: -1})
		setMode(t, s, config.ModeBlock, func(c *config.Config) { c.Hosts["shop.example"] = config.HostOverride{Mode: mode} })
		for name, c := range tooLongHeads() {
			before := len(s.Events().List(events.Filter{}))
			if code, h := postSniff(t, s, c.p); code != wire.SniffSkip {
				t.Errorf("%s, %s: %d %v", mode, name, code, h)
			}
			list := s.Events().List(events.Filter{})
			if mode == config.ModeOff {
				if len(list) != 0 {
					t.Errorf("%s: an event for a host that is off", name)
				}
			} else if len(list) != before+1 || list[0].Action != events.ActionWouldBlock || list[0].LimitAction != "would_block" {
				t.Errorf("%s, %s: %d events more", mode, name, len(list)-before)
			}
		}
	}
}

// The limits are far above real requests: a long search, a full cookie jar.
// (Sizes up to the limit: wire.TestLongestAllowed…; here the race detector
// would use up the time allowed.)
func TestLongButNormalRequestHeadIsChecked(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.BodyTimeoutMS = config.MaxTimeoutMS })
	normal := func(uri string) wire.InspectPayload {
		return payload("PROPFIND", uri, "", func(p *wire.InspectPayload) {
			p.Method = http.MethodGet
			p.Header["Cookie"] = []string{"session=" + strings.Repeat("0123456789abcdef", 1<<9)}
		})
	}
	fill := "&note=" + strings.Repeat("word+", 1<<9)
	if code, h := postSniff(t, s, normal("/list?q=garden"+fill)); code != wire.SniffSkip {
		t.Fatalf("normal request: %d %v", code, h)
	}
	if code, h := postSniff(t, s, normal("/list?q="+strings.ReplaceAll(jsonSQLi, " ", "+")+fill)); code != wire.SniffDeny || !strings.HasPrefix(h.Get("X-Zoraxy-Deny-Reason"), "waf-942") {
		t.Fatalf("attack beside a long cookie: %d %v", code, h)
	}
}

// Zoraxy finds the host by the part before the colon. The settings must be
// the ones of that host, also when the rest is too long to read.
func TestTooLongHostKeepsItsSettings(t *testing.T) {
	longPort := func(p *wire.InspectPayload) {
		p.Host = "shop.example:" + strings.Repeat("&", 400<<10)
		p.Hostname = p.Host
	}
	lost := func(p *wire.InspectPayload) { // nothing readable names the host
		p.Method, p.ClientIP = strings.Repeat("&", 400<<10), strings.Repeat("9", 8<<10)
	}
	for name, c := range map[string]struct {
		change       payloadOpt
		global, host string
		denied       bool
	}{
		"blocks":                       {longPort, config.ModeOff, config.ModeBlock, true},
		"learns":                       {longPort, config.ModeBlock, config.ModeLearn, false},
		"off":                          {longPort, config.ModeBlock, config.ModeOff, false},
		"unknown, one host blocks":     {lost, config.ModeOff, config.ModeBlock, true},
		"unknown, no host ever blocks": {lost, config.ModeLearn, config.ModeReport, false},
	} {
		s := newSvc(t, Options{MaintenanceEvery: -1})
		setMode(t, s, c.global, func(x *config.Config) { x.Hosts["shop.example"] = config.HostOverride{Mode: c.host} })
		code, h := postSniff(t, s, payload("GET", "/list", "", c.change))
		if (code == wire.SniffDeny) != c.denied || c.denied && h.Get("X-Zoraxy-Deny-Status") != "431" {
			t.Errorf("%s: %d %v", name, code, h)
		}
	}
}

// The settings are those of the host Zoraxy routes to: what comes before the
// first colon, whatever follows it, and no other spelling of a name. Else a
// client could pick the settings of another host.
func TestHostSpellingKeepsItsSettings(t *testing.T) {
	attack := func(host string) payloadOpt {
		return func(p *wire.InspectPayload) {
			p.Host, p.Hostname, p.RouteID = host, host, "" // Zoraxy sends no route
			p.RequestURI = "/list?q=1%27%20OR%201%3D1--%20UNION%20SELECT%20password%20FROM%20users"
			p.URL = p.RequestURI
		}
	}
	const off, learn, block = config.ModeOff, config.ModeLearn, config.ModeBlock
	for host, c := range map[string]struct {
		global, own string
		denied      bool
		name        string // in the event
	}{
		"shop.example":       {off, block, true, "shop.example"},
		"SHOP.example:443":   {off, block, true, "shop.example"},
		"shop.example:443:1": {off, block, true, "shop.example"},
		"shop.example:[":     {learn, block, true, "shop.example"},
		"shop.example:]:":    {off, block, true, "shop.example"},
		"shop.example::1":    {off, block, true, "shop.example"},
		"db":                 {off, block, true, "db"},
		"db::1":              {off, block, true, "db"}, // reads as an IPv6 address
		"DB:1:2:3:4:5:6:7":   {off, block, true, "db"},
		"[2001:db8::1]:443":  {off, block, true, "2001:db8::1"},
		"shop.example:443:2": {block, off, false, ""},
		// Zoraxy knows no such hosts: these go to a wildcard rule at most.
		"shop.example.":           {block, off, true, "shop.example."},
		"[shop.example]":          {block, off, true, "[shop.example]"},
		"[shop.example]:443":      {block, off, true, "[shop.example]"},
		"[192.0.2.1]:443":         {block, off, true, "[192.0.2.1]"},
		" shop.example":           {block, off, true, " shop.example"},
		"shop.example\t":          {block, off, true, "shop.example\t"},
		"shop.example\u00a0":      {block, off, true, "shop.example\u00a0"},
		"other.shop.example:80:1": {block, off, true, "other.shop.example"},
	} {
		s := newSvc(t, Options{MaintenanceEvery: -1})
		setMode(t, s, c.global, func(x *config.Config) {
			for _, name := range []string{"shop.example", "db", "2001:db8::1", "192.0.2.1"} {
				x.Hosts[name] = config.HostOverride{Mode: c.own}
			}
		})
		if code, h := postSniff(t, s, payload("GET", "/list", "", attack(host))); (code == wire.SniffDeny) != c.denied {
			t.Errorf("%q: %d %v", host, code, h)
		}
		if ev := s.Events().List(events.Filter{Limit: 1}); c.denied && (len(ev) != 1 || ev[0].Host != c.name) {
			t.Errorf("%q: event %+v", host, ev)
		}
	}
}

// The rules still read the Host header as it was sent.
func TestRulesSeeTheWholeHostHeader(t *testing.T) {
	rec := &clientIPRecorder{}
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return rec, nil }})
	setMode(t, s, config.ModeReport)
	postSniff(t, s, payload("GET", "/list", "", func(p *wire.InspectPayload) { p.Host = "Shop.example:443:1" }))
	if r := rec.last; r == nil || r.Host != "shop.example" || r.HostHeader != "Shop.example:443:1" {
		t.Fatalf("%+v", r)
	}
}

// "CONNECT  HTTP/1.1" has no address at all, and Go's server accepts it.
func TestMissingAddressIsRefused(t *testing.T) {
	for _, closed := range []bool{false, true} {
		s := newSvc(t, Options{MaintenanceEvery: -1})
		setMode(t, s, config.ModeOff, func(x *config.Config) {
			x.FailClosed = closed
			x.Hosts["shop.example"] = config.HostOverride{Mode: config.ModeBlock}
			x.Hosts["wiki.example"] = config.HostOverride{Mode: config.ModeLearn}
		})
		none := func(p *wire.InspectPayload) { p.URL, p.RequestURI, p.RouteID = "", "", "" }
		if code, h := postSniff(t, s, payload("CONNECT", "", "", none)); code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "400" {
			t.Errorf("closed=%t: %d %v", closed, code, h)
		}
		if code, _ := postSniff(t, s, payload("CONNECT", "", "", none, func(p *wire.InspectPayload) { p.Host, p.Hostname = "wiki.example", "wiki.example" })); code != wire.SniffSkip {
			t.Errorf("learning: %d", code)
		}
	}
}
