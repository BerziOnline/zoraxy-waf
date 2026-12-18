package community

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
)

// An entry for a bundled app always continues above the
// bundled version (else this build would not offer it), a proposal against a
// version the plugin never had is refused, and a line the entry already covers
// is refused even when the entry's line switches off more rules.
func TestPrepareContinuesAboveTheBundledVersion(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	bundled, _ := profiles.Get("mattermost")
	old := addition("mattermost", 0).exception()
	old.Rules = []int{942100, 942151}
	stale := profiles.Profile{SchemaVersion: 1, ID: bundled.ID, Name: bundled.Name, Version: bundled.Version - 1, Homepage: bundled.Homepage, Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: []profiles.Exception{old}}
	base, _ := canonical(Catalogue{Schema: CatalogueSchema, Version: 1, Profiles: []profiles.Profile{stale}})

	next := addition("mattermost", bundled.Version)
	next.Argument = "json.title"
	a, ap := approvedAddition(t, next, private, now)
	payload, err := PrepareCatalogue(base, a, ap, SHA256(base), "test-broker-instance", selfPublished("approver", private), 2, now)
	if err != nil {
		t.Fatalf("addition to an entry below the bundled version: %v", err)
	}
	var c Catalogue
	json.Unmarshal(payload, &c)
	if c.Profiles[0].Version != bundled.Version+1 || len(c.Profiles[0].Exceptions) != 2 {
		t.Fatalf("entry: %+v", c.Profiles[0])
	}
	if offer, ok := OfferedProfile(c.Profiles[0]); !ok || len(offer.Exceptions) != len(bundled.Exceptions)+2 {
		t.Fatalf("this build offers the entry with both additions: ok=%v", ok)
	}

	// The entry already switches 942151 off for this field (together with 942100).
	covered := addition("mattermost", bundled.Version)
	a, ap = approvedAddition(t, covered, private, now)
	if _, err := PrepareCatalogue(base, a, ap, SHA256(base), "test-broker-instance", selfPublished("approver", private), 2, now); err == nil {
		t.Fatal("addition the entry already covers accepted")
	}

	empty, _ := canonical(Catalogue{Schema: CatalogueSchema, Version: 0, Profiles: []profiles.Profile{}})
	far := addition("mattermost", bundled.Version+3)
	a, ap = approvedAddition(t, far, private, now)
	if _, err := PrepareCatalogue(empty, a, ap, SHA256(empty), "test-broker-instance", selfPublished("approver", private), 1, now); err == nil {
		t.Fatal("proposal against a version the plugin never had accepted")
	}
}
