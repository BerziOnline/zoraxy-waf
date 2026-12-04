package service

import (
	"context"
	"testing"

	"zoraxy-waf-plugin/internal/config"
)

// Fresh install: 1000 fields, overflow rejected. The 4800-field probe is then
// rejected by rule 200005 exactly as configured; the self-test must report
// that as a pass, not as a failure.
func TestSelfTestBulkRejectedByFieldLimitPasses(t *testing.T) {
	if raceBuild {
		t.Skip("real deadline checked in non-race gate")
	}
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock)
	result, err := s.SelfTest(context.Background(), "mm.home.example")
	if err != nil {
		t.Fatal(err)
	}
	var bulk *SelfCheck
	for i := range result.Checks {
		if result.Checks[i].Name == "bulk-4800" {
			bulk = &result.Checks[i]
		}
	}
	if bulk == nil {
		t.Fatal("bulk probe missing")
	}
	if !bulk.Pass || bulk.Action != "deny" || !bulk.LimitRejected || bulk.Limit != config.FieldLimit || bulk.Reason != "waf-200005" || bulk.Error != "" {
		t.Fatalf("field-limit rejection as configured must pass: %+v", *bulk)
	}
	for _, c := range result.Checks {
		if !c.Pass {
			t.Fatalf("%s: %+v", c.Name, c)
		}
	}
}

// A rejection by anything other than the field limit stays a failure.
func TestSelfTestBulkLimitFlagOnlyForFieldLimitRule(t *testing.T) {
	c := SelfCheck{Name: "bulk-4800", Action: "deny", Reason: "waf-942100"}
	if bulkLimitRejected(c.Reason) {
		t.Fatal("a CRS rule is not the field limit")
	}
	if !bulkLimitRejected("waf-200005") {
		t.Fatal("the body field limit counts")
	}
	if bulkLimitRejected("waf-200004") {
		t.Fatal("the URL field limit cannot reject a body-only probe; its limit would be a different number")
	}
}
