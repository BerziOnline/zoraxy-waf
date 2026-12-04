package community

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func sample() Proposal {
	return Proposal{Schema: ProposalSchema, Service: "mattermost", ProfileVersion: 3, Kind: "exception", Rules: []int{942100}, TargetClass: "sqli", Argument: "json.message", Method: "POST", Path: "/api/v4/posts"}
}
func TestProposalPrivacyAndGate(t *testing.T) {
	p := sample()
	b, id, err := Preview(p)
	if err != nil || len(id) != 64 {
		t.Fatalf("preview: %s %v", id, err)
	}
	q, err := ParseProposal(b)
	if err != nil || q.Path != p.Path {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Proposal){
		func(p *Proposal) { p.Path = "/api/v4/posts?private-token" }, func(p *Proposal) { p.Path = "/*" },
		func(p *Proposal) { p.Argument = "json.*" }, func(p *Proposal) { p.Argument = "" },
		func(p *Proposal) { p.TargetClass = "secret"; p.Rules = nil }, func(p *Proposal) { p.Rules = []int{949110} },
		func(p *Proposal) { p.Rules = []int{942999} }, func(p *Proposal) { p.Kind = "method" },
		func(p *Proposal) { p.Service = "private.example" }, func(p *Proposal) { p.ProfileVersion = -1 },
	} {
		q := sample()
		mutate(&q)
		if _, _, err := Preview(q); err == nil {
			t.Fatalf("accepted %+v", q)
		}
	}
	for _, wire := range [][]byte{append([]byte(" "), b...), append(b, []byte("{}")...), bytes.Replace(b, []byte(`"kind":"exception"`), []byte(`"kind":"exception","host":"private.invalid"`), 1), bytes.Replace(b, []byte(`"kind":"exception"`), []byte(`"kind":"exception","kind":"exception"`), 1)} {
		if _, err := ParseProposal(wire); err == nil {
			t.Fatal("invalid accepted")
		}
	}
}
func TestPolicyEveryRulePassesActualRuntimeValidator(t *testing.T) {
	for class, ids := range policy.Classes {
		for _, id := range ids {
			p := sample()
			p.TargetClass = class
			p.Rules = []int{id}
			if err := p.Validate(); err != nil {
				t.Errorf("%+v: %v", p, err)
			}
		}
	}
}
func TestSharedGolden(t *testing.T) {
	b, err := os.ReadFile("../../community/testdata/privacy.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Proposal    Proposal `json:"input"`
		Canonical   string   `json:"output"`
		Fingerprint string   `json:"fingerprint"`
	}
	if err = json.Unmarshal(b, &vectors); err != nil || len(vectors) == 0 {
		t.Fatal(err)
	}
	golden := vectors[0]
	wire, id, err := Preview(golden.Proposal)
	if err != nil || string(wire) != golden.Canonical || id != golden.Fingerprint {
		t.Fatalf("golden mismatch %s %s %v", wire, id, err)
	}
}
