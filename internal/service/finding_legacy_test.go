package service

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/learning"
)

func TestLegacyAndMarkedLocal(t *testing.T) {
	var ev events.Event
	json.Unmarshal([]byte(`{"client_ip":"192.168.1.20"}`), &ev)
	if learning.IsLocalEvent(ev) {
		t.Error("unmarked legacy event counted local")
	}
	json.Unmarshal([]byte(`{"client_ip":"192.168.1.20","client_ip_checked":true}`), &ev)
	if !learning.IsLocalEvent(ev) {
		t.Error("marked private direct event not local")
	}
	json.Unmarshal([]byte(`{"client_ip":"192.168.1.20","client_ip_checked":true,"client_ip_claimed":"198.51.100.1"}`), &ev)
	if learning.IsLocalEvent(ev) {
		t.Error("marked disagreement counted local")
	}
}
func TestProfileBoundary(t *testing.T) {
	c := config.Default()
	c.Hosts["app.home.example"] = config.HostOverride{Mode: config.ModeLearn, Profiles: []config.AppliedProfile{{ID: "wordpress", Version: 1}}}
	if findingAppContext(c, "app.home.example", "/wp-login.php-other") != "" {
		t.Error("profile prefix escaped path segment")
	}
	if findingAppContext(c, "app.home.example", "/wp-login.php") != "wordpress" {
		t.Error("exact path lost")
	}
}
func TestIgnoredSources(t *testing.T) {
	now := time.Now()
	f := learning.Finding{Method: "POST", Path: "/api", FirstSeen: now, LastSeen: now, Rules: []learning.Rule{{ID: 942100}}}
	ev := events.Event{ClientIPChecked: true, Time: now, Method: f.Method, Path: f.Path, ClientIP: "192.168.1.20", AnomalyScore: 5, Matches: []engine.Match{{RuleID: 942100, Targets: []string{"ARGS:q"}}}}
	normal := findingEvidence(f, []events.Event{ev})
	if normal.AppSamples != 0 {
		t.Fatal("legacy address alone looks app-like")
	}
	ev.ClientIPVerified = true
	normal = findingEvidence(f, []events.Event{ev})
	ignored := findingEvidence(f, []events.Event{ev}, true)
	if normal.AppSamples != 1 || ignored.AppSamples != 0 || ignored.AttackSamples != 1 {
		t.Fatal("ignored private source must not look app-like", normal, ignored)
	}
}
func TestBoundedClaims(t *testing.T) {
	now := time.Now()
	f := learning.Finding{Method: "POST", Path: "/api", FirstSeen: now, LastSeen: now, Rules: []learning.Rule{{ID: 942100}}}
	rows := []events.Event{}
	for i := 0; i < 5; i++ {
		rows = append(rows, events.Event{Time: now, Method: f.Method, Path: f.Path, UserAgent: fmt.Sprintf("%d\n\x1b%s", i, fmt.Sprintf("%0300d", i)), ContentType: fmt.Sprintf("text/x-%d\r\n", i), Matches: []engine.Match{{RuleID: 942100, Targets: []string{"ARGS:q"}}}})
	}
	e := findingEvidence(f, rows)
	b, _ := json.Marshal(e)
	var got map[string]any
	json.Unmarshal(b, &got)
	if len(e.UserAgents) != 3 || len(e.ContentTypes) != 3 || got["user_agents_more"] != float64(2) || got["content_types_more"] != float64(2) {
		t.Error("claims must show three and exact remainder", string(b))
	}
	for _, s := range append(e.UserAgents, e.ContentTypes...) {
		if len([]rune(s)) > 120 {
			t.Error("claim too long")
		}
		for _, r := range s {
			if r < 32 || r == 127 {
				t.Error("control character in claim")
			}
		}
	}
}
