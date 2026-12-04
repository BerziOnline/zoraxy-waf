package community

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/profiles"
)

func TestPrivacyV2Golden(t *testing.T) {
	b, err := os.ReadFile("../../community/testdata/privacy.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name   string   `json:"name"`
		Input  Proposal `json:"input"`
		Output string   `json:"output"`
		Error  string   `json:"error"`
	}
	if err = json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			b, _, err := Preview(v.Input)
			if v.Error != "" {
				if err == nil || err.Error() != v.Error {
					t.Fatalf("want %q got %v", v.Error, err)
				}
				return
			}
			if err != nil || string(b) != v.Output {
				t.Fatalf("want %s got %s %v", v.Output, b, err)
			}
			if _, err = ParseProposal(b); err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestPrivacyV2RejectsRawTransportAndOldSchema(t *testing.T) {
	p := sample()
	p.Schema = "waf-profile-proposal/v1"
	if _, _, err := Preview(p); err == nil {
		t.Fatal("v1")
	}
	b, _, err := Preview(sample())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"host", "domain", "ip", "port", "body", "headers", "cookies", "query", "reason", "notes", "count", "timestamp", "install_id"} {
		raw := strings.Replace(string(b), `"kind":"exception"`, `"kind":"exception","`+key+`":"private"`, 1)
		if _, err := ParseProposal([]byte(raw)); err == nil {
			t.Fatal(key)
		}
	}
	p = sample()
	p.Path = "/api/12345678/view"
	raw, _ := canonical(p)
	if _, err := ParseProposal(raw); err == nil {
		t.Fatal("unsanitized wire")
	}
}
func TestPrivacyPinnedRules(t *testing.T) {
	ids, err := profiles.RuleIDs()
	if err != nil {
		t.Fatal(err)
	}
	for class, rules := range policy.Classes {
		for _, id := range rules {
			if !ids[id] {
				t.Fatalf("%s %d not pinned", class, id)
			}
			p := sample()
			p.TargetClass = class
			p.Rules = []int{id}
			if err := p.Validate(); err != nil {
				t.Fatalf("%d: %v", id, err)
			}
		}
	}
}
