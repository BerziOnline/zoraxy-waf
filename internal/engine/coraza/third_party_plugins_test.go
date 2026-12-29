package coraza

import (
	"context"
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/crsplugins"
	"zoraxy-waf-plugin/internal/engine"
)

func TestThirdPartyPluginExclusionsRemainHostScoped(t *testing.T) {
	const (
		plexHost  = "plex.example.test"
		vimbHost  = "mail-admin.example.test"
		otherHost = "other.example.test"
	)
	e, err := NewWithPlugins([]int{1}, 5, map[string][]string{
		"plex-rule-exclusions-plugin": {plexHost},
		"vimbadmin-crs-plugin":        {vimbHost},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	inspectHost := func(t *testing.T, host string, r *engine.Request) engine.Decision {
		t.Helper()
		r.Host = host
		d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	for _, tc := range []struct {
		name, host, anotherProfileHost string
		request                        func() *engine.Request
		rule                           int
	}{
		{"plex-playback", plexHost, vimbHost, func() *engine.Request {
			// Upstream tests/regression/plex-rule-exclusions-plugin/9530100.yaml, test 1.
			return get("/video/:/transcode/universal/start.m3u8?path=%2Flibrary%2Fmetadata%2F1&X-Plex-Client-Profile-Extra=add-transcode-target(type%3DvideoProfile%26context%3Dstreaming%26protocol%3Ddash%26container%3Dmp4%26videoCodec%3Dh264%26audioCodec%3Daac)")
		}, 932235},
		{"vimbadmin-login", vimbHost, plexHost, func() *engine.Request {
			// Upstream tests/regression/vimbadmin-crs-plugin/9529101.yaml, test 1.
			// A synthetic symbol-heavy password in a normal login form.
			return post("/auth/login", "application/x-www-form-urlencoded", "username=admin&password=%27%20OR%201%3D1--%20%3Cscript%3E&csrf=a1b2c3d4e5f6a7b8c9d0")
		}, 942100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookalikes := []string{otherHost, tc.anotherProfileHost, "x" + tc.host, tc.host + ".example.test", strings.Replace(tc.host, ".", "x", 1), tc.host + "."}
			for _, host := range lookalikes {
				if d := inspectHost(t, host, tc.request()); !hasRuleInRange(d, tc.rule, tc.rule) {
					t.Errorf("host %s lost CRS rule %d: %v", host, tc.rule, ruleIDs(d))
				}
			}
			for _, host := range []string{tc.host, strings.ToUpper(tc.host) + ":443"} {
				if d := inspectHost(t, host, tc.request()); d.Interrupted || hasRuleInRange(d, tc.rule, tc.rule) {
					t.Errorf("profiled host %s still flags legitimate traffic: %v", host, ruleIDs(d))
				}
			}
		})
	}
	// This profile enables exclusions, not upstream's optional strict allowlist.
	if d := inspectHost(t, vimbHost, get("/mailbox/list?feature=preview")); d.Interrupted || hasRuleInRange(d, 9529220, 9529230) {
		t.Errorf("profile enabled ViMbAdmin strict allowlisting: %v", ruleIDs(d))
	}
	for _, a := range attacks {
		for _, host := range []string{plexHost, vimbHost, otherHost} {
			if d := inspectHost(t, host, get("/search?"+a.param+"="+q(a.value))); !d.Interrupted || !hasRuleInRange(d, a.lo, a.hi) {
				t.Errorf("generic attack %s not blocked by CRS on %s: %v", a.name, host, ruleIDs(d))
			}
		}
	}
}

func TestCRSPluginGatePrecedesPhaseOneConfig(t *testing.T) {
	before, _, err := crsplugins.Directives(map[string][]string{
		"vimbadmin-crs-plugin": {"mail-admin.example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	gate := strings.Index(before, "ctl:ruleRemoveById=9529000-9529999")
	optIn := strings.Index(before, "id:9529001,")
	config := strings.Index(before, "id:9529010,")
	if gate < 0 || optIn <= gate || config <= optIn {
		t.Fatalf("expected the host gate and opt-in before upstream's phase-1 config; offsets gate=%d opt-in=%d config=%d", gate, optIn, config)
	}
}
