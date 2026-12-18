package community

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
)

type maintainerVectors struct {
	KeySeedHex           string `json:"key_seed_hex"`
	Artifact             string `json:"artifact"`
	Challenge            string `json:"challenge"`
	Issue                int    `json:"issue"`
	ApproveDiff          string `json:"approve_diff"`
	Approval             string `json:"approval"`
	RejectionNow         int64  `json:"rejection_now"`
	RejectionFingerprint string `json:"rejection_fingerprint"`
	Rejection            string `json:"rejection"`
}

func loadMaintainerVectors(t *testing.T) (maintainerVectors, ed25519.PrivateKey) {
	t.Helper()
	b, err := os.ReadFile("../../community/testdata/maintainer-signatures.json")
	if err != nil {
		t.Fatal(err)
	}
	var v maintainerVectors
	if err = json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	seed, err := hex.DecodeString(v.KeySeedHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatal("key seed")
	}
	return v, ed25519.NewKeyFromSeed(seed)
}

// The device tool writes exactly the bytes of the broker's own offline helpers,
// and the approval passes the check the catalogue is prepared with.
func TestMaintainerSignaturesMatchTheBrokerHelpers(t *testing.T) {
	v, key := loadMaintainerVectors(t)
	approval, err := SignApproval([]byte(v.Artifact), []byte(v.Challenge), v.Issue, v.ApproveDiff, key, time.Unix(1800000000, 0))
	if err != nil || string(approval) != v.Approval {
		t.Fatalf("approval differs from sign-approval.mjs: %v\n%s\n%s", err, approval, v.Approval)
	}
	rejection, err := SignRejection([]byte(v.Challenge), v.Issue, v.RejectionFingerprint, key, time.Unix(v.RejectionNow, 0))
	if err != nil || string(rejection) != v.Rejection {
		t.Fatalf("rejection differs from sign-rejection.mjs: %v\n%s\n%s", err, rejection, v.Rejection)
	}
	now := time.Now()
	baseline, _ := canonical(Catalogue{Schema: CatalogueSchema, Profiles: []profiles.Profile{}})
	identity := profiles.Profile{SchemaVersion: 1, ID: "new-service", Name: "New Service", Homepage: "https://service.example", Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: []profiles.Exception{}}
	if _, err := PrepareCatalogue(baseline, []byte(v.Artifact), approval, SHA256(baseline), "test-instance", selfPublished("approver", key), 1, now, identity); err != nil {
		t.Fatalf("the signed approval must prepare a catalogue: %v", err)
	}
}

func TestMaintainerSignsOnlyWhatWasReviewed(t *testing.T) {
	v, key := loadMaintainerVectors(t)
	now := time.Unix(1800000000, 0)
	other := strings.Repeat("ab", 32)
	tamper := func(s, old, new string) []byte {
		if !strings.Contains(s, old) {
			t.Fatalf("vector lacks %q", old)
		}
		return []byte(strings.Replace(s, old, new, 1))
	}
	cases := map[string]func() ([]byte, error){
		"another hash than the change": func() ([]byte, error) {
			return SignApproval([]byte(v.Artifact), []byte(v.Challenge), v.Issue, other, key, now)
		},
		"expired challenge": func() ([]byte, error) {
			return SignApproval([]byte(v.Artifact), []byte(v.Challenge), v.Issue, v.ApproveDiff, key, time.Unix(4102444800, 0))
		},
		"challenge of another proposal": func() ([]byte, error) {
			return SignApproval([]byte(v.Artifact), tamper(v.Challenge, v.RejectionFingerprint, other), v.Issue, v.ApproveDiff, key, now)
		},
		"change that is not the proposal's": func() ([]byte, error) {
			return SignApproval(tamper(v.Artifact, `"next_version":1`, `"next_version":2`), []byte(v.Challenge), v.Issue, v.ApproveDiff, key, now)
		},
		"no issue number": func() ([]byte, error) {
			return SignApproval([]byte(v.Artifact), []byte(v.Challenge), 0, v.ApproveDiff, key, now)
		},
		"rejection of another proposal": func() ([]byte, error) {
			return SignRejection([]byte(v.Challenge), v.Issue, other, key, now)
		},
	}
	for name, fn := range cases {
		if b, err := fn(); err == nil || b != nil {
			t.Errorf("%s: signed %s", name, b)
		}
	}
}

// The approval review stacks the line on the published catalogue: a line the
// entry already holds is refused, another line on the same field joins it.
func TestPreviewAdditionStacksOnTheCurrentCatalogue(t *testing.T) {
	v, _ := loadMaintainerVectors(t)
	now := time.Now()
	read := func(c Catalogue, err error) Catalogue {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	fresh := read(PreviewAddition(nil, []byte(v.Artifact), now))
	if len(fresh.Profiles) != 1 || fresh.Profiles[0].ID != "new-service" || len(fresh.Profiles[0].Exceptions) != 1 {
		t.Fatalf("%+v", fresh)
	}
	line := func(rules ...int) profiles.Exception {
		return profiles.Exception{Rules: rules, Method: "POST", Path: "/api/*/posts", Argument: "json.message", TargetClass: "sqli", Reason: "This narrowly scoped exception requires explicit administrator review."}
	}
	entry := profiles.Profile{SchemaVersion: 1, ID: "new-service", Name: "New Service", Version: 1, Homepage: "https://service.example", Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`)}
	catalogue := func(lines ...profiles.Exception) []byte {
		e := entry
		e.Exceptions = lines
		b, _ := canonical(Catalogue{Schema: CatalogueSchema, Version: 4, IssuedAt: now.Unix() - 60, Profiles: []profiles.Profile{e}})
		return b
	}
	if _, err := PreviewAddition(catalogue(line(942100)), []byte(v.Artifact), now); err == nil {
		t.Fatal("a line the entry already holds must be refused")
	}
	stacked := read(PreviewAddition(catalogue(line(942190)), []byte(v.Artifact), now))
	if stacked.Version != 5 || len(stacked.Profiles) != 1 || stacked.Profiles[0].Version != 2 || len(stacked.Profiles[0].Exceptions) != 2 || stacked.Profiles[0].Name != "New Service" {
		t.Fatalf("%+v", stacked)
	}
}

// A new service whose id sorts before an existing entry previews fine (the
// catalogue keeps its ids in order), and an artifact whose change is not the
// proposal's is refused.
func TestPreviewAdditionSortsAndChecksTheArtifact(t *testing.T) {
	v, _ := loadMaintainerVectors(t)
	now := time.Now()
	zeta := profiles.Profile{SchemaVersion: 1, ID: "zeta-app", Name: "Zeta", Version: 1, Homepage: "https://zeta.example", Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: []profiles.Exception{{Rules: []int{942100}, Method: "POST", Path: "/api/x", Argument: "json.text", TargetClass: "sqli", Reason: "This narrowly scoped exception requires explicit administrator review."}}}
	current, _ := canonical(Catalogue{Schema: CatalogueSchema, Version: 2, IssuedAt: now.Unix() - 60, Profiles: []profiles.Profile{zeta}})
	c, err := PreviewAddition(current, []byte(v.Artifact), now)
	if err != nil || len(c.Profiles) != 2 || c.Profiles[0].ID != "new-service" || c.Profiles[1].ID != "zeta-app" {
		t.Fatalf("sorted preview: %+v %v", c, err)
	}
	if _, err := PreviewAddition(nil, []byte(strings.Replace(v.Artifact, `"next_version":1`, `"next_version":2`, 1)), now); err == nil {
		t.Fatal("an artifact whose change is not the proposal's must be refused")
	}
}
