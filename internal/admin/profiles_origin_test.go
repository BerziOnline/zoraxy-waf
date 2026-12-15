package admin

import (
	"encoding/json"
	"strings"
	"testing"
)

// The host page shows where a profile comes from as an icon:
// the plugin's own profiles, official OWASP CRS plugins and community CRS plugins.
func TestProfilesAPINamesOrigin(t *testing.T) {
	_, h := setup(t)
	w := call(h, "GET", "/ui/api/profiles", "", "trusted", "")
	var list []struct {
		ID         string `json:"id"`
		CRSPlugin  string `json:"crs_plugin"`
		Origin     string `json:"origin"`
		Repository string `json:"repository"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list) == 0 {
		t.Fatal(w.Code, w.Body)
	}
	for _, p := range list {
		switch {
		case p.CRSPlugin == "":
			if p.Origin != "plugin" || p.Repository != "" {
				t.Fatalf("own profile %s: %+v", p.ID, p)
			}
		case strings.HasPrefix(p.Repository, "https://github.com/coreruleset/"):
			if p.Origin != "crs" {
				t.Fatalf("official CRS plugin %s: %+v", p.ID, p)
			}
		default:
			if p.Origin != "crs-community" || !strings.HasPrefix(p.Repository, "https://github.com/") {
				t.Fatalf("community CRS plugin %s: %+v", p.ID, p)
			}
		}
	}
	seen := map[string]string{}
	for _, p := range list {
		seen[p.ID] = p.Origin
	}
	if seen["immich"] != "plugin" || seen["wordpress"] != "crs" || seen["plex"] != "crs-community" || seen["vimbadmin"] != "crs-community" {
		t.Fatalf("origins: %v", seen)
	}
}
