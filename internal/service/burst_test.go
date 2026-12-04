package service

import (
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

func TestBurstSummaryNamesWhoWhatWhere(t *testing.T) {
	s := newSvc(t, Options{})
	now := time.Now()
	add := func(ip, country, host, action string, d time.Duration) {
		s.Events().Add(events.Event{ID: events.NewID(), Time: now.Add(-d), ClientIP: ip, Country: country, Host: host, RouteID: host, Method: "POST", Path: "/wp-comments-post.php",
			Action: action, Matches: []engine.Match{{RuleID: 942100, Targets: []string{"ARGS_POST:comment_parent"}}}})
	}
	for i := 0; i < 4; i++ {
		add("203.0.113.7", "UA", "shop.example", events.ActionBlocked, time.Minute)
	}
	add("198.51.100.2", "", "blog.example", events.ActionWouldBlock, time.Minute)
	add("192.0.2.1", "", "shop.example", events.ActionAllowed, time.Minute) // not an attack
	add("192.0.2.2", "", "shop.example", events.ActionBlocked, time.Hour)   // before the window
	b := s.burstSummary(now.Add(-10 * time.Minute))
	if b.Sampled != 5 || b.DistinctIPs != 2 || b.IPs[0] != (alerts.Top{Key: "203.0.113.7 (UA)", Count: 4}) {
		t.Fatalf("summary %+v", b)
	}
	if b.Targets[0].Key != "shop.example POST /wp-comments-post.php, field comment_parent" || b.Types[0].Key != "SQL injection" || len(b.Passed) != 1 || b.Passed[0] != "blog.example" {
		t.Fatalf("summary %+v", b)
	}
}
