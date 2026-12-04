package service

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

// Exercise the shared entry point, not a second resolver in the tests.
func TestClientIPIngress(t *testing.T) {
	for _, tc := range []struct {
		name, peer, core, key string
		xff                   []string
		want                  string
	}{
		{"edge_x_real_ip", "172.16.90.9:443", "192.0.2.77", "X-Forwarded-For", []string{"203.0.113.9"}, "203.0.113.9"},
		{"forged_first_xff", "172.16.90.9", "172.16.30.5", "X-Forwarded-For", []string{"172.16.30.5, 203.0.113.9"}, "203.0.113.9"},
		{"normal_edge", "172.16.90.9:443", "203.0.113.9", "X-Forwarded-For", []string{"203.0.113.9"}, "203.0.113.9"},
		{"direct_forgery_ignored", "203.0.113.9:4000", "203.0.113.9", "X-Forwarded-For", []string{"10.0.0.1"}, "203.0.113.9"},
		{"cloudflare_style", "172.16.90.9:443", "198.51.100.4", "X-Forwarded-For", []string{"198.51.100.4"}, "198.51.100.4"},
		{"multiple_headers", "172.16.90.9:443", "10.0.0.1", "x-fOrWaRdEd-FoR", []string{"10.0.0.1, 192.0.2.1", " 203.0.113.9:1234 , garbage", " , unknown "}, "203.0.113.9"},
		{"ipv6_port", "[2001:db8::1]:443", "10.0.0.1", "X-Forwarded-For", []string{"10.0.0.1", " [2001:db8::9]:1234, invalid "}, "2001:db8::9"},
		{"ipv6_brackets", "[2001:db8::1]:443", "10.0.0.1", "X-Forwarded-For", []string{"[2001:db8::9]"}, "2001:db8::9"},
		{"ipv6_bare", "2001:db8::1", "10.0.0.1", "X-Forwarded-For", []string{"2001:db8::9"}, "2001:db8::9"},
		{"xff_mapped", "172.16.90.9:443", "10.0.0.1", "X-Forwarded-For", []string{"::ffff:203.0.113.9"}, "203.0.113.9"},
		{"mapped_direct", "[::ffff:203.0.113.9]:443", "203.0.113.9", "X-Forwarded-For", []string{"10.0.0.1"}, "203.0.113.9"},
		{"mapped_core_direct", "203.0.113.9:443", "::ffff:203.0.113.9", "X-Forwarded-For", []string{"10.0.0.1"}, "203.0.113.9"},
		{"empty_client", "[::ffff:203.0.113.9]:443", "", "X-Forwarded-For", []string{"10.0.0.1"}, "203.0.113.9"},
		{"empty_remote", "", "192.0.2.77", "X-Forwarded-For", []string{"203.0.113.9"}, "203.0.113.9"},
		{"empty_both", "", "", "X-Forwarded-For", []string{"10.0.0.1"}, ""},
		{"invalid_peer", "not-an-ip:443", "", "X-Forwarded-For", []string{"10.0.0.1"}, ""},
		{"only_x_real_ip", "172.16.90.9:443", "192.0.2.77", "X-Forwarded-For", nil, "192.0.2.77"},
		{"all_garbage", "172.16.90.9:443", "::ffff:192.0.2.77", "X-Forwarded-For", []string{"garbage, unknown, 999.0.0.1, example.org:123"}, "192.0.2.77"},
		{"xff_zone", "172.16.90.9:443", "192.0.2.77", "X-Forwarded-For", []string{"fe80::1%eth0"}, "fe80::1"},
		{"zone_direct", "[fe80::1%eth0]:443", "fe80::1%eth0", "X-Forwarded-For", []string{"10.0.0.1"}, "fe80::1"},
		{"bad_port_skipped", "172.16.90.9:443", "10.0.0.1", "X-Forwarded-For", []string{"203.0.113.9, 10.0.0.1:bad, [::1]:99999"}, "203.0.113.9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Service{}
			p := payload("GET", "/", "")
			p.RemoteAddr, p.ClientIP = tc.peer, tc.core
			p.Header[tc.key] = tc.xff
			p.Header["X-Real-Ip"] = []string{"192.0.2.77"}
			p.Header["CF-Connecting-IP"] = []string{"198.51.100.4"}
			b, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			b = bytes.Replace(b, []byte(`"client_ip":`), []byte(`"client_ip_claimed":"forged-audit","client_ip":`), 1)
			r := httptest.NewRequest("POST", "/inspect", bytes.NewReader(b))
			got, ok := s.decodePayload(httptest.NewRecorder(), r)
			if !ok {
				t.Fatal("decode failed")
			}
			if got.ClientIP != tc.want {
				t.Errorf("client IP = %q; want %q", got.ClientIP, tc.want)
			}
			wantClaim := ""
			if tc.core != tc.want {
				wantClaim = tc.core
			}
			if got.ClientIPClaimed != wantClaim {
				t.Errorf("claimed IP = %q; want %q", got.ClientIPClaimed, wantClaim)
			}
			stats, _ := json.Marshal(s.Stats())
			var counts map[string]uint64
			json.Unmarshal(stats, &counts)
			var corrected uint64
			if tc.core != tc.want {
				corrected = 1
			}
			if counts["ClientIPCorrected"] != corrected {
				t.Errorf("correction count: %s; want %d", stats, corrected)
			}
		})
	}
}

type clientIPRecorder struct{ seen string }

func (e *clientIPRecorder) Capabilities() engine.Capabilities { return engine.Capabilities{} }
func (e *clientIPRecorder) Health() engine.Health             { return engine.Health{} }
func (e *clientIPRecorder) Close() error                      { return nil }
func (e *clientIPRecorder) Inspect(_ context.Context, r *engine.Request, _ engine.Options) (engine.Decision, error) {
	e.seen = r.ClientIP
	return engine.Decision{Interrupted: true, Status: 403}, nil
}

func assertClientIPEvent(t *testing.T, ev events.Event, ip, claim string) {
	t.Helper()
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["client_ip"] != ip {
		t.Errorf("event IP = %v; want %s", fields["client_ip"], ip)
	}
	got, present := fields["client_ip_claimed"]
	if claim == "" {
		if present {
			t.Errorf("unexpected claimed IP: %v", got)
		}
	} else if !present || got != claim {
		t.Errorf("claimed IP = %v (present %v); want %s", got, present, claim)
	}
}

func TestClientIPEventsAndEngine(t *testing.T) {
	for _, route := range []string{"inspect", "sniff", "early_missing_body", "capacity_oversize"} {
		t.Run(route, func(t *testing.T) {
			e := &clientIPRecorder{}
			s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return e, nil }})
			setMode(t, s, config.ModeBlock, func(c *config.Config) { c.FailClosed = true; c.StructuredOversize = "reject" })
			for _, claim := range []string{"192.0.2.77", "203.0.113.9"} {
				p := payload("POST", "/ip-test", "x=1")
				p.ClientIP, p.RemoteAddr = claim, "172.16.90.9:443"
				p.Header["X-Forwarded-For"] = []string{"203.0.113.9"}
				p.Header["X-Real-Ip"] = []string{claim}
				switch route {
				case "inspect":
					callInspect(t, s, p)
				case "sniff":
					callSniff(t, s, p)
				case "early_missing_body":
					p.Header["Content-Length"] = []string{"3"}
					callSniff(t, s, p)
				case "capacity_oversize":
					p.BodyIncluded, p.BodyTruncated = true, true
					release := occupyQoS(t, s, true)
					callInspect(t, s, p)
					release()
				}
				if route == "inspect" || route == "sniff" {
					if e.seen != "203.0.113.9" {
						t.Errorf("engine used claimed IP %q", e.seen)
					}
				}
				rows := s.Events().List(events.Filter{Limit: 1})
				if len(rows) != 1 {
					t.Fatal("missing event")
				}
				wantClaim := claim
				if claim == "203.0.113.9" {
					wantClaim = ""
				}
				assertClientIPEvent(t, rows[0], "203.0.113.9", wantClaim)
				encoded, _ := json.Marshal(rows[0])
				var fields map[string]any
				json.Unmarshal(encoded, &fields)
				if fields["client_ip_checked"] != true {
					t.Error("ingress path did not persist checked marker", route)
				}
			}
		})
	}
}

func TestClientIPLearningCannotForgeLocalClients(t *testing.T) {
	s, _ := learningService(t, 7) // real Coraza, learning, stored events and decision-aid evidence
	for _, claim := range []string{"172.16.30.5", "192.168.1.6"} {
		p := payload("GET", "/ip-finding?q="+q("<script>alert(1)</script>"), "")
		p.ClientIP, p.RemoteAddr = claim, "172.16.90.9:443"
		p.Header["X-Real-Ip"] = []string{claim}
		p.Header["X-Forwarded-For"] = []string{claim + ", 203.0.113.9"}
		if code, _ := callSniff(t, s, p); code != wire.SniffSkip {
			t.Fatalf("sniff = %d", code)
		}
	}
	st := status(t, s, "shop.example")
	if len(st.Findings) == 0 {
		t.Fatal("missing real learning finding")
	}
	for _, f := range st.Findings {
		if f.Local != 0 || len(f.Clients) != 1 {
			t.Errorf("learning used forged clients: %+v", f.Finding)
		}
		e := f.Evidence
		if e.Samples != 2 || e.Clients != 1 || e.LocalClients != 0 || e.LocalSamples != 0 || e.InternetNoLoginSamples != 2 {
			t.Errorf("decision aid used forged local IPs: %+v", e)
		}
	}
	for _, ev := range s.Events().List(events.Filter{}) {
		if ev.ClientIP != "203.0.113.9" {
			t.Errorf("stored forged IP: %s", ev.ClientIP)
		}
	}
}

// The wire map is not canonicalised: several spellings of the header must
// still give one deterministic answer (Go randomises map iteration).
func TestClientIPCaseVariantsDeterministic(t *testing.T) {
	p := payload("GET", "/", "")
	p.RemoteAddr, p.ClientIP = "172.16.90.9:443", "192.0.2.77"
	p.Header["X-Forwarded-For"] = []string{"203.0.113.9"}
	p.Header["x-forwarded-for"] = []string{"198.51.100.7"}
	p.Header["X-FORWARDED-FOR"] = []string{"garbage"}
	first := effectiveClientIP(p)
	if first == "" || first == "192.0.2.77" {
		t.Fatalf("unexpected answer %q", first)
	}
	for i := 0; i < 200; i++ {
		if got := effectiveClientIP(p); got != first {
			t.Fatalf("answer changed between runs: %q then %q", first, got)
		}
	}
}

// A trusted proxy that sets only X-Real-Ip and passes the client's own
// X-Forwarded-For through: the rightmost entry is then the client's claim.
// Such requests must never count as local unless both answers are private.
func TestClientIPDisagreementNeverLocal(t *testing.T) {
	s, _ := learningService(t, 7)
	for _, forged := range []string{"172.16.30.5", "192.168.1.6"} {
		p := payload("GET", "/ip-disagree?q="+q("<script>alert(1)</script>"), "")
		p.ClientIP, p.RemoteAddr = "203.0.113.9", "172.16.90.9:443"
		p.Header["X-Real-Ip"] = []string{"203.0.113.9"}
		p.Header["X-Forwarded-For"] = []string{forged}
		if code, _ := callSniff(t, s, p); code != wire.SniffSkip {
			t.Fatalf("sniff = %d", code)
		}
	}
	st := status(t, s, "shop.example")
	if len(st.Findings) == 0 {
		t.Fatal("missing real learning finding")
	}
	for _, f := range st.Findings {
		if f.Local != 0 {
			t.Errorf("learning counted a disputed address as local: %+v", f.Finding)
		}
		if e := f.Evidence; e.LocalClients != 0 || e.LocalSamples != 0 {
			t.Errorf("decision aid counted a disputed address as local: %+v", e)
		}
	}
}
