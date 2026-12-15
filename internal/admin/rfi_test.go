package admin

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/profiles"
	"zoraxy-waf-plugin/internal/service"
)

func TestMattermostV3OffersV4WithoutApplying(t *testing.T) {
	s, h := setup(t)
	host := "chat.example.test"
	// Reconstruct the shipped v3 policy: v4 differs only by the four 931120 entries.
	p, _ := profiles.Get("mattermost")
	_, err := s.Apply(func(c *config.Config) error {
		ap := config.AppliedProfile{ID: "mattermost", Version: 3}
		for _, ex := range p.Exceptions {
			if ex.Protocol != "" { // added in v5
				continue
			}
			for _, id := range ex.Rules {
				if id == 931120 {
					continue
				}
				eid := fmt.Sprintf("v3-%d", len(c.Exceptions))
				ap.ExceptionIDs = append(ap.ExceptionIDs, eid)
				c.Exceptions = append(c.Exceptions, config.Exception{ID: eid, Host: host, RuleID: id, Method: ex.Method, Path: ex.Path, Argument: ex.Argument, Reason: ex.Reason, Source: "profile:mattermost@3", CreatedAt: time.Now().UTC(), NoExpiry: true})
			}
		}
		c.Hosts[host] = config.HostOverride{Mode: config.ModeReport, Profiles: []config.AppliedProfile{ap}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	before := s.Current()
	w := call(h, "GET", "/ui/api/hosts", "", "trusted", "")
	var bodyHosts struct {
		Hosts []service.HostStatus `json:"hosts"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &bodyHosts) != nil {
		t.Fatal(w.Code, w.Body)
	}
	found := false
	for _, hs := range bodyHosts.Hosts {
		if hs.Host == host {
			for _, ap := range hs.AppliedProfiles {
				if ap.ID == "mattermost" {
					found = ap.Version == 3 && ap.UpdateAvailable
				}
			}
		}
	}
	if !found {
		t.Fatal("v4 update not offered", w.Body)
	}
	w = call(h, "GET", "/ui/api/profiles/preview?host="+host+"&id=mattermost", "", "trusted", "")
	var preview service.ProfilePreview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &preview) != nil || preview.Profile.Version != p.Version || preview.Unchanged {
		t.Fatal(w.Code, w.Body)
	}
	added := 0
	for _, ex := range preview.Added {
		if ex.RuleID == 931120 {
			added++
			if ex.Host != host || ex.MatchesScope("alias.example.test", host, ex.Method, ex.Path) {
				t.Fatal("profile must remain exact-host")
			}
		}
	}
	if added != 4 {
		t.Fatal("wrong number of RFI scopes", added)
	}
	if !reflect.DeepEqual(before, s.Current()) {
		t.Fatal("GET/preview changed policy")
	}
	body := fmt.Sprintf(`{"host":%q,"id":"mattermost","action":"apply","confirm_methods":true,"revision":%d}`, host, before.Revision)
	w = call(h, "POST", "/ui/api/profiles/change", body, "trusted", "trusted")
	if w.Code != 200 || s.Current().Hosts[host].Profiles[0].Version != p.Version {
		t.Fatal(w.Code, w.Body)
	}
}

func TestEventsAPIValueSpacesTriState(t *testing.T) {
	s, h := setup(t)
	for _, tc := range []struct{ id, flag string }{{"sentence", `,"value_spaces":true`}, {"bare", `,"value_spaces":false`}, {"legacy", ""}} {
		// Decode actual legacy/new persisted JSON, not a Go bool default.
		var m engine.Match
		if err := json.Unmarshal([]byte(`{"rule_id":931120,"targets":["ARGS:json.message"]`+tc.flag+`}`), &m); err != nil {
			t.Fatal(err)
		}
		s.Events().Add(events.Event{ID: tc.id, Host: "chat.example", Time: time.Now(), Matches: []engine.Match{m}})
		w := call(h, "GET", "/ui/api/events/"+tc.id, "", "trusted", "")
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		var ev struct {
			Matches []map[string]any `json:"matches"`
		}
		if json.Unmarshal(w.Body.Bytes(), &ev) != nil || len(ev.Matches) != 1 {
			t.Fatal(w.Body)
		}
		got, ok := ev.Matches[0]["value_spaces"]
		if tc.id == "legacy" {
			if ok {
				t.Fatal("absence became false")
			}
		} else if !ok || got != (tc.id == "sentence") {
			t.Fatal("lost tri-state", w.Body)
		}
	}
}
