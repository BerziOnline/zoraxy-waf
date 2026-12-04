package admin

import (
	"encoding/json"
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/service"
)

func TestShareHidingAndMediaChoice(t *testing.T) {
	f := newCommunityFixture(t)
	p := f.preview(t)
	w := f.request("GET", "/ui/api/community/preview?exception_id=saved&service=mattermost&hide=%5B2%5D", nil)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var hidden service.SharePreview
	json.Unmarshal(w.Body.Bytes(), &hidden)
	if !strings.Contains(hidden.Body, `"path":"/api/*/posts"`) || hidden.Fingerprint == p.Fingerprint {
		t.Fatal(hidden)
	}
	if f.s.Current().Exceptions[0].Path != "/api/v4/posts" {
		t.Fatal("preview changed local scope")
	}
	if w = f.request("GET", "/ui/api/community/preview?exception_id=saved&service=mattermost&hide=%5B0%5D", nil); w.Code != 422 {
		t.Fatal("hidden root", w.Code)
	}
	_, err := f.s.Apply(func(c *config.Config) error {
		c.Exceptions[0].RuleID = 920420
		c.Exceptions[0].Argument = ""
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	w = f.request("GET", "/ui/api/community/preview?exception_id=saved&service=mattermost", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "body-form") || strings.Contains(w.Body.String(), "media_type") {
		t.Fatal("body form not automatic", w.Code, w.Body.String())
	}
	// Old callers may send a query label; it has no influence on the proposal.
	original := w.Body.String()
	w = f.request("GET", "/ui/api/community/preview?exception_id=saved&service=mattermost&media_type=text%2Fplain", nil)
	if w.Code != 200 || w.Body.String() != original {
		t.Fatal("label influenced preview")
	}
	if f.hits.Load() != 0 {
		t.Fatal("preview made network request")
	}
	stale := map[string]any{"broker_url": p.BrokerURL, "exception_id": p.ExceptionID, "service": p.Service, "fingerprint": p.Fingerprint, "revision": p.Revision}
	if w = f.request("POST", "/ui/api/community/submit", stale); w.Code != 405 {
		t.Fatal("stale share accepted", w.Code)
	}
	_, err = f.s.Apply(func(c *config.Config) error {
		c.Exceptions[0].Protocol = "body-form"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	w = f.request("GET", "/ui/api/community/preview?exception_id=saved&service=mattermost&media_type=application%2Fcsp-report", nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), "csp-report") || !strings.Contains(w.Body.String(), "body-form") {
		t.Fatal("stored media overwritten", w.Code, w.Body.String())
	}
}
