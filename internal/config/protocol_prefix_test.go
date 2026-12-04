package config

import (
	"testing"
	"time"
)

func TestProtocolPrefixRefused(t *testing.T) {
	for _, path := range []string{"/api/*", "/api*", "/api/*/view/*"} {
		for _, variant := range []string{"empty-body", "body-form"} {
			e := Exception{ID: "protocol", Host: "app.example", Path: path, Method: "GET", RuleID: 920420, Protocol: variant, Reason: "A narrow protocol exception", CreatedAt: time.Now(), NoExpiry: true}
			if variant == "empty-body" {
				e.RuleID = 920180
			}
			if e.validate() == nil {
				t.Errorf("accepted %s %s", variant, path)
			}
		}
	}
}

func TestUnmarkedInteriorNeverMatches(t *testing.T) {
	for _, syntax := range []int{0, 1, 3, 2} {
		e := Exception{Host: "app.example", Path: "/a/*/b", PathSyntax: syntax}
		if got := e.MatchesScope("app.example", "", "GET", "/a/x/b"); got != (syntax == 2) {
			t.Errorf("syntax %d got %v", syntax, got)
		}
	}
}
