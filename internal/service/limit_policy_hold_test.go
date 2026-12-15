package service

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

func TestLimitPolicyFreshOversizeLearningHold(t *testing.T) {
	s, ck := learningService(t, 7)
	if _, err := s.Apply(func(c *config.Config) error { c.MaxBodyKB = 1; return nil }); err != nil {
		t.Fatal(err)
	}
	p := payload("POST", "/bulk/123", `{"a":"`+strings.Repeat("v", 2000)+`"}`, withCType("application/json"), withHost("bulk.example", ""))
	code, _ := callSniff(t, s, p)
	if code != wire.SniffSkip {
		t.Fatal("learning blocked", code)
	}
	list := s.Events().List(events.Filter{})
	if len(list) != 1 || list[0].Action != events.ActionWouldBlock {
		t.Fatalf("oversize needs would-block event: %+v", list)
	}
	ck.Add(8 * 24 * time.Hour)
	if len(s.LearningTick()) != 0 {
		t.Fatal("unresolved limit finding graduated")
	}
	st := status(t, s, "bulk.example")
	if st.Open != 1 || st.Learning.State != "held" {
		t.Fatalf("limit without auth must hold: %+v", st)
	}
	if st.Findings[0].Path != "/bulk/{id}" {
		t.Fatal(st.Findings[0].Path)
	}
	if err := s.DismissFinding("bulk.example", st.Findings[0].Key, true); err != nil {
		t.Fatal(err)
	}
	if len(s.LearningTick()) != 1 {
		t.Fatal("accept rejection did not resolve finding")
	}
	if code, h := callSniff(t, s, p); code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "413" {
		t.Fatal(code, h)
	}
}

func TestUploadAddressStillRejectsLargeJSON(t *testing.T) {
	s, _ := learningService(t, 7)
	setMode(t, s, config.ModeBlock, func(c *config.Config) {
		c.MaxBodyKB = 1
		c.PathBudgets = []config.PathBudget{{ID: "photos", Host: "bulk.example", Path: "/photos", Method: "POST", UploadOversize: "prefix", CreatedAt: s.Now()}}
	})
	p := payload("POST", "/photos", `{"a":"`+strings.Repeat("v", 2000)+`"}`, withCType("application/json"), withHost("bulk.example", ""))
	if code, h := callSniff(t, s, p); code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "413" {
		t.Fatal(code, h)
	}
}
func TestLimitPolicyFreshFieldLearningHold(t *testing.T) {
	s, ck := learningService(t, 7)
	if _, err := s.Apply(func(c *config.Config) error { c.MaxFields = 8; c.FieldOverflow = config.FieldOverflowBlock; return nil }); err != nil {
		t.Fatal(err)
	}
	p := fieldPayload("bulk.example", "json", 9)
	if code, _ := callSniff(t, s, p); code != wire.SniffSkip {
		t.Fatal(code)
	}
	ck.Add(8 * 24 * time.Hour)
	if len(s.LearningTick()) != 0 {
		t.Fatal("field limit without login graduated")
	}
	st := status(t, s, "bulk.example")
	if st.Open != 1 || st.Learning.State != "held" {
		t.Fatalf("missing field finding: %+v", st)
	}
}

func TestLimitPolicyDecisionMetadata(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.MaxFields = 8; c.FieldOverflow = config.FieldOverflowBlock })
	p := fieldPayload("bulk.example", "json", 9)
	original := string(p.Body)
	if code, _ := callSniff(t, s, p); code != wire.SniffDeny {
		t.Fatal(code)
	}
	if string(p.Body) != original {
		t.Fatal("request changed")
	}
	ev := s.Events().List(events.Filter{})[0]
	b, _ := json.Marshal(ev)
	var got map[string]any
	json.Unmarshal(b, &got)
	for _, k := range []string{"url_field_limit", "url_field_overflow", "body_limit_bytes", "oversize_action", "body_fields", "limit_action"} {
		if _, ok := got[k]; !ok {
			t.Errorf("decision-time metadata missing: %s in %s", k, b)
		}
	}
	if fmt.Sprint(got["limit_action"]) != "blocked" {
		t.Fatal(got)
	}
}
