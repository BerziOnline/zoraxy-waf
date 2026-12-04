package profiles

import "testing"

func TestProtocolPrefixRefused(t *testing.T) {
	for _, path := range []string{"/api/*", "/api*", "/api/*/view/*"} {
		for _, variant := range []string{"", "empty-body", "body-form"} {
			p, _ := Get("mattermost")
			e := Exception{Path: path, Method: "GET", TargetClass: "protocol", Rules: []int{920420}, Protocol: variant, Reason: "This is a narrow protocol exception."}
			if variant == "empty-body" {
				e.Rules = []int{920180}
			}
			p.Exceptions = []Exception{e}
			if p.Validate() == nil {
				t.Errorf("accepted %s %s", variant, path)
			}
		}
	}
}
func TestOrphanMediaTypeRefused(t *testing.T) {
	e := Exception{Path: "/api/view", Method: "GET", TargetClass: "protocol", Rules: []int{920420}, MediaType: "application/json", Reason: "This is a narrow protocol exception."}
	if wholeRequestAllowed(e) {
		t.Error("orphan media type allowed")
	}
	p, _ := Get("mattermost")
	p.Exceptions = []Exception{e}
	if p.Validate() == nil {
		t.Error("orphan media type profile accepted")
	}
}
