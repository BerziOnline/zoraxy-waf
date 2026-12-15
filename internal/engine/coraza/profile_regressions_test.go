package coraza

import (
	"context"
	"strconv"
	"testing"

	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/pathscope"
	"zoraxy-waf-plugin/internal/profiles"
)

// profileExclusions turns the shipped profile entries that cover one request
// into the per-transaction exclusions the service would pass to the engine.
func profileExclusions(t *testing.T, id, method, path string) []engine.Exclusion {
	t.Helper()
	p, ok := profiles.Get(id)
	if !ok {
		t.Fatalf("profile %s missing", id)
	}
	out := []engine.Exclusion{}
	for _, ex := range p.Exceptions {
		if ex.Method != method || !pathscope.Match(ex.Path, path) {
			continue
		}
		for _, rule := range ex.Rules {
			out = append(out, engine.Exclusion{RuleID: rule, Argument: ex.Argument, Protocol: ex.Protocol, MediaType: ex.MediaType})
		}
	}
	return out
}

// Requests shaped like the apps send them (all IDs synthetic): each request is
// a false alarm without the profile and passes with it; a changed body is still
// checked.
func TestProfilesCoverAppRequests(t *testing.T) {
	e, err := New([]int{1}, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	request := func(method, path, ctype, body string) *engine.Request {
		return &engine.Request{Method: method, RawURI: path, Host: "app.example", Body: []byte(body), Header: map[string][]string{
			"Content-Type": {ctype}, "Content-Length": {strconv.Itoa(len(body))}, "User-Agent": {"Mozilla/5.0"}, "Accept": {"*/*"}}}
	}
	for _, tc := range []struct {
		name, profile, method, path, ctype, body, attack string
	}{
		// Immich web "Download" as ZIP: the default archive size of 4 GiB is a
		// number 942220 treats as an integer overflow attack.
		{"immich zip download", "immich", "POST", "/api/download/info", "application/json",
			`{"assetIds":["00000000-0000-4000-8000-000000000001"],"archiveSize":4294967296}`,
			`{"assetIds":["00000000-0000-4000-8000-000000000001"],"archiveSize":"1' OR 1=1-- -"}`},
		// Mattermost Mobile 2.45/2.46 "Mark as unread": a JSON body labelled text/plain.
		{"mattermost mark unread", "mattermost", "POST", "/api/v4/users/exampleuser000000000000001/posts/examplepost000000000000001/set_unread", "text/plain; charset=utf-8",
			`{"collapsed_threads_supported":true}`,
			`collapsed=<script>alert(1)</script>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ex := profileExclusions(t, tc.profile, tc.method, tc.path)
			inspect := func(body string, exclusions []engine.Exclusion) engine.Decision {
				d, err := e.Inspect(context.Background(), request(tc.method, tc.path, tc.ctype, body), engine.Options{ParanoiaLevel: 1, Exclusions: exclusions})
				if err != nil {
					t.Fatal(err)
				}
				return d
			}
			if d := inspect(tc.body, nil); !d.Interrupted {
				t.Fatalf("expected the false alarm without the profile: %v", ruleIDs(d))
			}
			if len(ex) == 0 {
				t.Fatal("the profile has no entry for this request")
			}
			if d := inspect(tc.body, ex); d.Interrupted {
				t.Fatalf("profile does not cover the request: %v", ruleIDs(d))
			}
			if d := inspect(tc.attack, ex); !d.Interrupted {
				t.Fatalf("an attack in the same request passes with the profile: %v", ruleIDs(d))
			}
		})
	}
}
