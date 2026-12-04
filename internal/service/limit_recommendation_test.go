package service

import (
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
)

func TestLimitRecommendationRespectsExistingExceptionsAndSevenDays(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock, func(c *config.Config) {
		c.MaxFields = 8
		c.FieldOverflow = config.FieldOverflowPrefix
		c.Exceptions = []config.Exception{{ID: "bulk", Host: "app.example", Method: "POST", Path: "/bulk", RuleID: config.FieldLimitRuleBody, CreatedAt: s.Now(), NoExpiry: true, Reason: "approved bulk API"}}
	})
	now := s.Now()
	for _, x := range []struct {
		path string
		age  time.Duration
	}{{"/bulk", 0}, {"/reject", 0}, {"/old", 8 * 24 * time.Hour}} {
		s.ev.Add(events.Event{ID: events.NewID(), Time: now.Add(-x.age), Host: "app.example", Method: "POST", Path: x.path, Action: events.ActionOversize, Partial: events.PartialFields, InspectionLimit: "fields", BodyFields: 9, URLFields: 0, ContentClass: "structured"})
	}
	rec := s.LimitsView("app.example")["recommended"].(limitRecommendation)
	if rec.OverflowCount != 2 || len(rec.Paths) != 1 || rec.Paths[0].Path != "/reject" {
		t.Fatalf("recommendation overclaims affected paths: %+v", rec)
	}
	if rec.Complete {
		t.Fatal("bounded retained logs cannot certify seven-day completeness")
	}
}
