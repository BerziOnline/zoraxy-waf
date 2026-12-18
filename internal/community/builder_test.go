package community

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
)

func TestPrepareAndSignCatalogueExactApproval(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pub, private, _ := ed25519.GenerateKey(rand.Reader)
	cp, ck, _ := ed25519.GenerateKey(rand.Reader)
	q := Proposal{Schema: ProposalSchema, Service: "mattermost", ProfileVersion: 3, Kind: "exception", Rules: []int{942151}, TargetClass: "sqli", Argument: "json.message", Method: "POST", Path: "/api/v4/posts"}
	bundled, _ := profiles.Get("mattermost")
	q.ProfileVersion = bundled.Version
	_, fp, _ := Preview(q)
	change := ApprovedChange{Schema: "waf-profile-change/v1", Service: q.Service, BaseVersion: q.ProfileVersion, NextVersion: q.ProfileVersion + 1, AddException: q.exception()}
	diff, _ := canonical(change)
	a, _ := canonical(ApprovedArtifact{Proposal: q, Diff: change})
	g := ApprovalGrant{Schema: "waf-profile-approval/v1", Audience: "test-broker-instance", Fingerprint: fp, DiffHash: digest("waf-profile-change/v1\n", diff), Nonce: "1234567890abcdef1234567890abcdef", Expires: now.Unix() + 3600, IssueNumber: 1}
	gb, _ := canonical(g)
	env := ApprovalEnvelope{Grant: g, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, append([]byte("waf-profile-approval/v1\n"), gb...)))}
	approval, _ := canonical(env)
	base := Catalogue{Schema: CatalogueSchema, Version: 0, Profiles: []profiles.Profile{{SchemaVersion: 1, ID: "mattermost", Name: "Mattermost", Version: 3, Homepage: "https://mattermost.com", Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: []profiles.Exception{}}}}
	base.Profiles[0].Version = q.ProfileVersion
	baseline, _ := canonical(base)
	// The root key (here also the catalogue key) lists both keys.
	pubs, err := SignPublishers(PublisherList{Version: 1, Publishers: map[string]string{"test-key": base64.StdEncoding.EncodeToString(cp), "approver": base64.StdEncoding.EncodeToString(pub)}}, "test-key", ck)
	if err != nil {
		t.Fatal(err)
	}
	onlyCatalogueKey := selfPublished("test-key", ck)
	payload, err := PrepareCatalogue(baseline, a, approval, SHA256(baseline), g.Audience, pubs, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignCatalogue(payload, SHA256(payload), "approver", ck, now); err == nil {
		t.Fatal("a key must be signed under the id the list gives it")
	}
	sig, err := SignCatalogue(payload, SHA256(payload), "test-key", ck, now)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := OpenCatalogueVerifier(filepath.Join(t.TempDir(), "state.json"), map[string]ed25519.PublicKey{"test-key": cp}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer verifier.Close()
	cat, err := verifier.VerifyAndRemember(payload, "test-key", sig)
	if err != nil || len(cat.Profiles) != 1 || cat.Profiles[0].Version != q.ProfileVersion+1 {
		t.Fatal(cat, err)
	}
	for _, tc := range []struct {
		name, hash, audience string
		artifact, approval   []byte
		publishers           PublisherEnvelope
	}{
		{"wrong baseline hash", "00", g.Audience, a, approval, pubs},
		{"wrong audience", SHA256(baseline), "other-instance", a, approval, pubs},
		{"approval key not on the list", SHA256(baseline), g.Audience, a, approval, onlyCatalogueKey},
		{"no list", SHA256(baseline), g.Audience, a, approval, PublisherEnvelope{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := PrepareCatalogue(baseline, tc.artifact, tc.approval, tc.hash, tc.audience, tc.publishers, 1, now); err == nil {
				t.Fatal("unsafe preparation")
			}
		})
	}
	if _, err := SignCatalogue(payload, "00", "test-key", ck, now); err == nil {
		t.Fatal("unsigned full-payload approval")
	}
	base.Profiles[0].Methods = json.RawMessage(`"app"`)
	bad, _ := canonical(base)
	if _, err := PrepareCatalogue(bad, a, approval, SHA256(bad), g.Audience, pubs, 1, now); err == nil {
		t.Fatal("blanket method grant")
	}
	var altered ApprovedArtifact
	json.Unmarshal(a, &altered)
	altered.Diff.AddException.Argument = "json.secret"
	bad, _ = canonical(altered)
	if _, err := PrepareCatalogue(baseline, bad, approval, SHA256(baseline), g.Audience, pubs, 1, now); err == nil {
		t.Fatal("changed approved diff")
	}
}
