package community

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
)

// A line found to be wrong after publication is withdrawn: its rules leave the
// next version of the entry, and the catalogue names the line with a reason so
// every plugin can show the hosts that still have it.
func TestWithdrawLine(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	notes := Proposal{Schema: ProposalSchema, Service: "notes", ProfileVersion: 0, Kind: "exception", Rules: []int{942100, 942190}, TargetClass: "sqli", Argument: "json.text", Method: "POST", Path: "/api/notes"}.runtimeProfile()
	base, _ := canonical(Catalogue{Schema: CatalogueSchema, Version: 4, IssuedAt: now.Unix() - 10, Profiles: []profiles.Profile{notes}})
	w := Withdrawal{Service: "notes", Method: "POST", Path: "/api/notes", Argument: "json.text", Rules: []int{942190}, Reason: "The app evaluates this field as a query since version 2.4."}
	next, err := WithdrawLine(base, SHA256(base), w, selfPublished("current", testKey), 5, now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ValidateCataloguePayload(next, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Profiles) != 1 || c.Profiles[0].Version != 2 || len(c.Profiles[0].Exceptions) != 1 || len(c.Profiles[0].Exceptions[0].Rules) != 1 || c.Profiles[0].Exceptions[0].Rules[0] != 942100 {
		t.Fatalf("entry without the withdrawn rule, next version: %+v", c.Profiles)
	}
	if len(c.Withdrawn) != 1 || c.Withdrawn[0].Reason != w.Reason {
		t.Fatalf("withdrawn list: %+v", c.Withdrawn)
	}
	if _, err := WithdrawLine(next, SHA256(next), w, selfPublished("current", testKey), 6, now); err == nil {
		t.Fatal("the same line twice")
	}
	// The last line of an app the plugin does not ship: the entry stays without
	// lines and its version moves on, because every plugin pinned the version it
	// saw; a later approval continues above it instead of starting at 1 again.
	w2 := w
	w2.Rules = []int{942100}
	last, err := WithdrawLine(next, SHA256(next), w2, selfPublished("current", testKey), 6, now)
	if err != nil {
		t.Fatal(err)
	}
	c = Catalogue{}
	json.Unmarshal(last, &c)
	if len(c.Profiles) != 1 || c.Profiles[0].Version != 3 || len(c.Profiles[0].Exceptions) != 0 || len(c.Withdrawn) != 2 {
		t.Fatalf("entry kept without lines at version 3, both withdrawals listed: %+v", c)
	}
	prop := Proposal{Schema: ProposalSchema, Service: "notes", Kind: "exception", Rules: []int{942100, 942190}, TargetClass: "sqli", Argument: "json.text", Method: "POST", Path: "/api/notes"}
	again, _ := canonical(ApprovedArtifact{Proposal: prop, Diff: ApprovedChange{Schema: "waf-profile-change/v1", Service: "notes", BaseVersion: 0, NextVersion: 1, AddException: prop.exception()}})
	if p, err := PreviewAddition(last, again, now); err != nil || len(p.Profiles) != 1 || p.Profiles[0].Version != 4 {
		t.Fatalf("a new approval continues above the withdrawn version: %+v %v", p, err)
	}
	// A line the plugin ships can be withdrawn too; nothing to remove from the catalogue.
	mm, _ := profiles.Get("mattermost")
	shipped := mm.Exceptions[0]
	w3 := Withdrawal{Service: "mattermost", Method: shipped.Method, Path: shipped.Path, Argument: shipped.Argument, Protocol: shipped.Protocol, Rules: shipped.Rules, Reason: "Withdrawn while checking the shipped profile."}
	if _, err := WithdrawLine(last, SHA256(last), w3, selfPublished("current", testKey), 7, now); err != nil {
		t.Fatalf("shipped line: %v", err)
	}
	for _, bad := range []Withdrawal{
		{Service: "notes", Method: "POST", Path: "/api/notes", Rules: []int{942100}, Reason: "short"},
		{Service: "notes", Method: "POST", Path: "/api/notes", Rules: []int{942100}, Reason: "two\nlines in the reason"},
		{Service: "notes", Method: "POST", Path: "/api/notes", Rules: []int{942190, 942100}, Reason: "Rules must be in ascending order."},
		{Service: "Notes!", Method: "POST", Path: "/api/notes", Rules: []int{942100}, Reason: "Service ids are lower case."},
	} {
		if _, err := WithdrawLine(base, SHA256(base), bad, selfPublished("current", testKey), 5, now); err == nil || !strings.Contains(err.Error(), "withdrawal rejected") {
			t.Fatalf("invalid withdrawal accepted: %+v %v", bad, err)
		}
	}
	if _, err := WithdrawLine(base, SHA256(next), w, selfPublished("current", testKey), 5, now); err == nil {
		t.Fatal("baseline hash must match")
	}
}
