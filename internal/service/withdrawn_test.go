package service

import (
	"testing"

	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
)

// Hosts that still have a withdrawn line: only exceptions the profile put
// there count, one hit per host with every exception id of the line.
func TestWithdrawnHits(t *testing.T) {
	w := community.Withdrawal{Service: "mattermost", Method: "POST", Path: "/api/v4/posts", Argument: "json.message", Rules: []int{942100, 942190}, Reason: "Withdrawn after review."}
	ex := func(id, host, source string, rule int) config.Exception {
		return config.Exception{ID: id, Host: host, Method: "POST", Path: "/api/v4/posts", Argument: "json.message", RuleID: rule, Source: source}
	}
	c := config.Config{Exceptions: []config.Exception{
		ex("a", "chat.example", "profile:mattermost@6", 942100),
		ex("b", "chat.example", "profile:mattermost@6", 942190),
		ex("c", "chat.example", "profile:mattermost@6", 942200), // another rule of the field stays
		ex("d", "other.example", "", 942100),                    // written by the admin
		ex("e", "team.example", "profile:mattermost@5", 942190),
		ex("f", "team.example", "profile:immich@3", 942100), // another profile
	}}
	hits := withdrawnHits(c, []community.Withdrawal{w})
	if len(hits) != 2 || hits[0].Host != "chat.example" || len(hits[0].ExceptionIDs) != 2 || hits[0].ExceptionIDs[0] != "a" || hits[0].ExceptionIDs[1] != "b" || hits[1].Host != "team.example" || len(hits[1].ExceptionIDs) != 1 || hits[1].ExceptionIDs[0] != "e" {
		t.Fatalf("hits: %+v", hits)
	}
	if got := withdrawnHits(c, nil); len(got) != 0 {
		t.Fatalf("no withdrawal, no hit: %+v", got)
	}
}
