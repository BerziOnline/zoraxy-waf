package community

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
)

// A catalogue entry for an app the plugin bundles carries only the reviewed
// additions; the bundled profile keeps its own lines, methods, detection and
// CRS package: a community update of Immich, Mattermost or Authentik must
// not remove what the plugin ships.

func approvedAddition(t *testing.T, q Proposal, key ed25519.PrivateKey, now time.Time) (artifact, approval []byte) {
	t.Helper()
	_, fp, err := Preview(q)
	if err != nil {
		t.Fatal(err)
	}
	change := ApprovedChange{Schema: "waf-profile-change/v1", Service: q.Service, BaseVersion: q.ProfileVersion, NextVersion: q.ProfileVersion + 1, AddException: q.exception()}
	diff, _ := canonical(change)
	artifact, _ = canonical(ApprovedArtifact{Proposal: q, Diff: change})
	g := ApprovalGrant{Schema: "waf-profile-approval/v1", Audience: "test-broker-instance", Fingerprint: fp, DiffHash: digest("waf-profile-change/v1\n", diff), Nonce: "1234567890abcdef1234567890abcdef", Expires: now.Unix() + 3600, IssueNumber: 1}
	gb, _ := canonical(g)
	approval, _ = canonical(ApprovalEnvelope{Grant: g, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte("waf-profile-approval/v1\n"), gb...)))})
	return artifact, approval
}

func addition(service string, version int) Proposal {
	return Proposal{Schema: ProposalSchema, Service: service, ProfileVersion: version, Kind: "exception", Rules: []int{942151}, TargetClass: "sqli", Argument: "json.note", Method: "POST", Path: "/api/probe/notes"}
}

func TestPrepareAddsToBundledAppsWithoutCopyingThem(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	empty, _ := canonical(Catalogue{Schema: CatalogueSchema, Version: 0, Profiles: []profiles.Profile{}})
	for _, id := range []string{"immich", "mattermost", "authentik"} {
		t.Run(id, func(t *testing.T) {
			bundled, _ := profiles.Get(id)
			a, ap := approvedAddition(t, addition(id, bundled.Version), private, now)
			payload, err := PrepareCatalogue(empty, a, ap, SHA256(empty), "test-broker-instance", selfPublished("approver", private), 1, now)
			if err != nil {
				t.Fatalf("first addition for a bundled app: %v", err)
			}
			var c Catalogue
			if err := json.Unmarshal(payload, &c); err != nil || len(c.Profiles) != 1 {
				t.Fatal(c, err)
			}
			entry := c.Profiles[0]
			if entry.Version != bundled.Version+1 || len(entry.Exceptions) != 1 || entry.Name != bundled.Name || entry.Homepage != bundled.Homepage {
				t.Fatalf("entry: %+v", entry)
			}
			offer, ok := OfferedProfile(entry)
			if !ok || offer.Version != entry.Version || len(offer.Exceptions) != len(bundled.Exceptions)+1 {
				t.Fatalf("offer keeps the bundled lines and adds one: ok=%v %+v", ok, offer)
			}
			if string(offer.Methods) != string(bundled.Methods) || !slices.Equal(offer.Detect.Paths, bundled.Detect.Paths) || offer.CRSPlugin != bundled.CRSPlugin {
				t.Fatalf("methods, detection and CRS package come from the plugin: %+v", offer)
			}
			if err := offer.Validate(); err != nil {
				t.Fatal(err)
			}
			// A host that has not applied the first update yet proposes against the
			// bundled version; its addition still joins the same entry.
			second := addition(id, bundled.Version)
			second.Argument = "json.title"
			a2, ap2 := approvedAddition(t, second, private, now)
			next, err := PrepareCatalogue(payload, a2, ap2, SHA256(payload), "test-broker-instance", selfPublished("approver", private), 2, now)
			if err != nil {
				t.Fatalf("second addition: %v", err)
			}
			json.Unmarshal(next, &c)
			if c.Profiles[0].Version != bundled.Version+2 || len(c.Profiles[0].Exceptions) != 2 {
				t.Fatalf("second entry: %+v", c.Profiles[0])
			}
			// The same addition twice, or one the plugin already ships, is refused.
			if _, err := PrepareCatalogue(next, a2, ap2, SHA256(next), "test-broker-instance", selfPublished("approver", private), 3, now); err == nil {
				t.Fatal("duplicate addition accepted")
			}
		})
	}
	bundled, _ := profiles.Get("immich")
	shipped := bundled.Exceptions[0]
	q := Proposal{Schema: ProposalSchema, Service: "immich", ProfileVersion: bundled.Version, Kind: "exception", Rules: shipped.Rules[:1], TargetClass: shipped.TargetClass, Argument: shipped.Argument, Method: shipped.Method, Path: shipped.Path, Protocol: shipped.Protocol}
	if _, err := Sanitize(q); err == nil {
		a, ap := approvedAddition(t, q, private, now)
		if _, err := PrepareCatalogue(empty, a, ap, SHA256(empty), "test-broker-instance", selfPublished("approver", private), 1, now); err == nil {
			t.Fatal("an addition the bundled profile already has was accepted")
		}
	}
}

func TestCatalogueEntryAtOrBelowTheBundledVersionOffersNothing(t *testing.T) {
	v, key, _ := catalogueTest(t)
	bundled, _ := profiles.Get("immich")
	entry := addition("immich", bundled.Version-1).runtimeProfile() // version == bundled
	c := Catalogue{Schema: CatalogueSchema, Version: 1, IssuedAt: time.Now().Unix() - 10, Profiles: []profiles.Profile{entry}, Publishers: selfPublished("current", testKey)}
	// A newer plugin release already ships the additions of an older entry:
	// the catalogue stays valid for the other apps and older plugin builds.
	got, err := verifyCat(v, key, c)
	if err != nil || len(got.Profiles) != 1 {
		t.Fatalf("superseded entry must not invalidate the catalogue: %v", err)
	}
	if _, ok := OfferedProfile(got.Profiles[0]); ok {
		t.Fatal("an entry at the bundled version is not an update")
	}
	// The offered profile does not repeat lines the bundled profile already has.
	same := entry
	same.Version = bundled.Version + 1
	same.Exceptions = append([]profiles.Exception{bundled.Exceptions[0]}, entry.Exceptions...)
	offer, ok := OfferedProfile(same)
	if !ok || len(offer.Exceptions) != len(bundled.Exceptions)+1 {
		t.Fatalf("covered line repeated: %d lines", len(offer.Exceptions))
	}
	// A service the plugin does not bundle is offered as published.
	other := entry
	other.ID, other.Name, other.Version = "community-only-app", "Community app", 1
	if offer, ok := OfferedProfile(other); !ok || len(offer.Exceptions) != 1 || string(offer.Methods) != `"website"` {
		t.Fatalf("community-only app: %v %+v", ok, offer)
	}
}
