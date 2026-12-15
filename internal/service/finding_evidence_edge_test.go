package service

import (
	"context"
	"encoding/json"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/profiles"
)

func TestEvidenceEdgeCases(t *testing.T) {
	now := time.Now()
	f := learning.Finding{Method: "GET", Path: "/flow", FirstSeen: now.Add(-time.Hour), LastSeen: now, Rules: []learning.Rule{{ID: 942100, Argument: "state"}}}
	for _, tc := range []struct {
		name    string
		matches []engine.Match
		want    bool
	}{{"unknown value", []engine.Match{{RuleID: 942100, Targets: []string{"ARGS_NAMES:state"}}, {RuleID: 999777, Targets: []string{"ARGS:payload"}}}, false}, {"link local", []engine.Match{{RuleID: 942100, Targets: []string{"ARGS:state"}}}, true}} {
		t.Run(tc.name, func(t *testing.T) {
			r := events.Event{ClientIPChecked: true, ID: "one", Time: now, Method: "GET", Path: "/flow", ClientIP: "169.254.1.2", AnomalyScore: 5, Matches: tc.matches}
			r.ClientIPVerified = true // link-local address is the direct peer in this case
			b, _ := json.Marshal(findingEvidence(f, []events.Event{r}))
			var e map[string]any
			json.Unmarshal(b, &e)
			if tc.want {
				if e["local_clients"] != float64(1) {
					t.Fatal(string(b))
				}
			} else if e["unknown_family"] != true || e["name_only"] != false {
				t.Fatal(string(b))
			}
		})
	}
}
func TestCommunityPartial(t *testing.T) {
	h := HostStatus{AppliedProfiles: []ProfileState{{AppliedProfile: config.AppliedProfile{ID: "app"}}}}
	f := FindingView{Finding: learning.Finding{Method: "POST", Path: "/posts", Rules: []learning.Rule{{ID: 942100, Argument: "q"}, {ID: 932125, Argument: "q"}}}}
	cat := community.ClientStatus{CatalogueReady: true, CatalogueToken: "test", Profiles: []profiles.Profile{{ID: "app", Version: 1, Exceptions: []profiles.Exception{{Method: "POST", Path: "/posts", Argument: "q", Rules: []int{942100}}}}}}
	if findingCommunity(h, f, cat) != nil {
		t.Fatal("partial coverage advertised as whole finding")
	}
}
func TestEffectiveSelfTest(t *testing.T) {
	if raceBuild {
		t.Skip("product deadline tested without race")
	}
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.Hosts["learn.example"] = config.HostOverride{Mode: config.ModeLearn} })
	r, err := s.SelfTest(context.Background(), "learn.example")
	if err != nil || r.Mode != "learn" || !r.Checks[1].Detected || !r.Checks[1].Pass || r.Checks[1].Action != "allow" {
		t.Fatalf("%+v %v", r, err)
	}
}
