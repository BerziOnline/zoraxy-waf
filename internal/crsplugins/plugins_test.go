package crsplugins

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// Host gates must run before a plugin's own config rules: ViMbAdmin's per-host
// opt-in (9529001) has to precede the defaults its config seeds (9529010), and
// an unassigned host must lose the whole ID block before any plugin rule runs.
func TestGatesPrecedePluginConfig(t *testing.T) {
	hosts := map[string][]string{}
	for _, p := range Manifest() {
		if p.Shipped {
			hosts[p.Name] = []string{"app.example"}
		}
	}
	pre, _, err := Directives(hosts)
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) int {
		i := strings.Index(pre, s)
		if i < 0 {
			t.Fatalf("%q missing", s)
		}
		return i
	}
	if at("id:9529001,") > at("id:9529010,") {
		t.Fatal("ViMbAdmin opt-in runs after its config defaults")
	}
	firstConfig := regexp.MustCompile(`(?m)^\s*"?id:(95\d{5})`)
	for i, p := range Manifest() {
		if !p.Shipped {
			continue
		}
		gate := at(fmt.Sprintf("id:%d,", 110000+i))
		for _, m := range firstConfig.FindAllStringSubmatchIndex(pre, -1) {
			var id int
			fmt.Sscan(pre[m[2]:m[3]], &id)
			if id >= p.Range.Start && id <= p.Range.End && id != 9529001 && m[0] < gate {
				t.Fatalf("%s: rule %d runs before its host gate", p.Name, id)
			}
		}
	}
}

// The registry type decides the origin icon; it must match the repository, and
// every bundled package is pinned to a full commit.
func TestManifestTypeMatchesRepository(t *testing.T) {
	official := regexp.MustCompile(`^https://github\.com/coreruleset/[a-z0-9-]+-plugin$`)
	thirdParty := map[string]bool{
		"https://github.com/davidscarth/plex-rule-exclusions-plugin": true,
		"https://github.com/eilandert/vimbadmin-crs-plugin":          true,
	}
	commit := regexp.MustCompile(`^[0-9a-f]{40}$`)
	for _, p := range Manifest() {
		switch p.Type {
		case "official":
			if !official.MatchString(p.Repository) {
				t.Errorf("%s: official but repository %s", p.Name, p.Repository)
			}
		case "3rd-party":
			if p.Shipped && !thirdParty[p.Repository] {
				t.Errorf("%s: bundled third-party repository %s is not approved", p.Name, p.Repository)
			}
		default:
			t.Errorf("%s: type %q", p.Name, p.Type)
		}
		if p.Shipped && !commit.MatchString(p.Commit) {
			t.Errorf("%s: commit %q is not a full pin", p.Name, p.Commit)
		}
	}
}
