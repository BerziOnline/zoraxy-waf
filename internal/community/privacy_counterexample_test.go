package community

import (
	"bytes"
	"strings"
	"testing"
)

// Concrete ways a proposal could leak private data; each must be rejected.
func TestPrivacyCounterexamples(t *testing.T) {
	for name, change := range map[string]func(*Proposal){
		"trace": func(p *Proposal) { p.Method = "TRACE" }, "connect": func(p *Proposal) { p.Method = "CONNECT" }, "short method": func(p *Proposal) { p.Method = "G" },
		"relative": func(p *Proposal) { p.Path = "api/item" }, "long scope": func(p *Proposal) { p.Path = "/" + strings.Repeat("ab/", 350) },
		"raw utf8 bound": func(p *Proposal) { p.Path = "/api/" + strings.Repeat("é", 5000) + "/view" },
		"empty body with type": func(p *Proposal) {
			p.TargetClass = "protocol"
			p.Argument = ""
			p.Rules = []int{920180}
			p.Protocol = "empty-body"
			p.MediaType = "text/plain"
		},
		"unsupported parser": func(p *Proposal) {
			p.TargetClass = "protocol"
			p.Argument = ""
			p.Rules = []int{920420}
			p.Protocol = "body-form"
			p.MediaType = "text/plain"
		},
		"mismatched rule": func(p *Proposal) {
			p.TargetClass = "protocol"
			p.Argument = ""
			p.Rules = []int{920180}
			p.Protocol = "body-form"
			p.MediaType = "application/json"
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := sample()
			change(&p)
			if _, _, err := Preview(p); err == nil {
				t.Fatal("unsafe proposal", p)
			}
		})
	}
	p := sample()
	p.Path = "/api/item name"
	b, _, err := Preview(p)
	if err != nil || !bytes.Contains(b, []byte(`"path":"/api/*"`)) {
		t.Fatalf("space sanitization %s %v", b, err)
	}
	b, _, _ = Preview(sample())
	for _, extra := range []string{`,"protocol":""`, `,"media_type":""`, `,"name":"New Name"`, `,"homepage":"https://private.example"`} {
		wire := bytes.Replace(b, []byte(`"kind":"exception"`), []byte(`"kind":"exception"`+extra), 1)
		if _, err := ParseProposal(wire); err == nil {
			t.Fatal("noncanonical or non-schema optional field", extra)
		}
	}
}
