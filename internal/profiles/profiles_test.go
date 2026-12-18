package profiles

import (
	"encoding/json"
	"testing"
	"testing/fstest"

	"zoraxy-waf-plugin/internal/crsplugins"
)

func TestShippedProfiles(t *testing.T) {
	for _, p := range All() {
		t.Run(p.ID, func(t *testing.T) {
			if err := p.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBundledCRSProfileInventory(t *testing.T) {
	profilesByPlugin := map[string][]string{}
	for _, p := range All() {
		if p.CRSPlugin != "" {
			profilesByPlugin[p.CRSPlugin] = append(profilesByPlugin[p.CRSPlugin], p.ID)
		}
	}
	for _, p := range crsplugins.Manifest() {
		ids := profilesByPlugin[p.Name]
		if p.Type != "official" && p.Type != "3rd-party" {
			t.Errorf("plugin %s has invalid registry type %q", p.Name, p.Type)
		}
		if p.Shipped && len(ids) != 1 {
			t.Errorf("bundled plugin %s needs exactly one embedded profile, got %v", p.Name, ids)
		}
		if !p.Shipped && (len(ids) != 0 || p.SkipReason == "") {
			t.Errorf("unbundled plugin %s needs a skip reason and no profile, got %q and %v", p.Name, p.SkipReason, ids)
		}
	}
}

func TestRejectBroadExceptions(t *testing.T) {
	p, _ := Get("mattermost")
	for name, change := range map[string]func(*Exception){"method": func(e *Exception) { e.Method = "" }, "path": func(e *Exception) { e.Path = "/*" }, "wildcard": func(e *Exception) { e.Path = "/a/x*/b" }, "attached-star": func(e *Exception) { e.Path = "/api/v4/posts*" }, "field": func(e *Exception) { e.Argument = "" }, "collection": func(e *Exception) { e.Argument = "ARGS:.*" }, "unknown": func(e *Exception) { e.Rules = []int{932999} }, "score": func(e *Exception) { e.Rules = []int{949110} }, "method-rule": func(e *Exception) { e.Rules = []int{911100} }, "reason": func(e *Exception) { e.Reason = "" },
		// Whole-request exceptions: only protocol rules, exact path, GET or HEAD.
		"whole-sqli": func(e *Exception) {
			e.Argument, e.Method, e.Path, e.Rules, e.TargetClass = "", "GET", "/api/v4/posts", []int{942100}, "sqli"
		},
		"whole-post": func(e *Exception) { e.Argument, e.Rules, e.TargetClass = "", []int{920420}, "protocol" },
		"whole-wildcard": func(e *Exception) {
			e.Argument, e.Method, e.Path, e.Rules, e.TargetClass = "", "GET", "/api/*", []int{920420}, "protocol"
		},
		"class-mismatch": func(e *Exception) { e.Rules = []int{942100} }} {
		t.Run(name, func(t *testing.T) {
			q := p
			q.Exceptions = append([]Exception{}, p.Exceptions...)
			change(&q.Exceptions[0])
			if q.Validate() == nil {
				t.Fatal("unsafe profile accepted")
			}
		})
	}
	b, _ := json.Marshal(p)
	b = append(b, []byte(` {}`)...)
	if _, err := Load(fstest.MapFS{"p.json": {Data: b}}); err == nil {
		t.Fatal("trailing data accepted")
	}
}

func TestSecretFieldRules(t *testing.T) {
	p, ok := Get("authentik")
	if !ok || p.Validate() != nil {
		t.Fatal("authentik profile must load")
	}
	secret, first := 0, -1
	for i, e := range p.Exceptions {
		if e.TargetClass == ClassSecret {
			secret++
			if first < 0 {
				first = i
			}
		}
	}
	if secret != 3 {
		t.Fatalf("want 3 secret fields, got %d", secret)
	}
	for name, change := range map[string]func(*Exception){
		"rules":     func(e *Exception) { e.Rules = []int{942100} },
		"field":     func(e *Exception) { e.Argument = "" },
		"wildcard":  func(e *Exception) { e.Path = "/application/o/*" },
		"get":       func(e *Exception) { e.Method = "GET" },
		"no safety": func(e *Exception) { e.AcceptedBlindSpot = nil },
		"other key": func(e *Exception) {
			e.AcceptedBlindSpot = map[string]string{"sqli": "The app only compares the value."}
		},
		"two keys": func(e *Exception) {
			e.AcceptedBlindSpot = map[string]string{"secret": "The app only compares the value.", "sqli": "The app only compares the value."}
		},
		"reason": func(e *Exception) { e.Reason = "secret" },
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			q.Exceptions = append([]Exception{}, p.Exceptions...)
			change(&q.Exceptions[first])
			if q.Validate() == nil {
				t.Fatal("unsafe secret field accepted")
			}
		})
	}
	q := p
	q.Exceptions = append(append([]Exception{}, p.Exceptions...), p.Exceptions[first])
	if q.Validate() == nil {
		t.Fatal("duplicate secret field accepted")
	}
}
