package community

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/profiles"
)

func TestPrepareNewService(t *testing.T) {
	now := time.Now()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	p := sample()
	p.Service = "new-service"
	p.ProfileVersion = 0
	p.Path = "/a/*/b"
	_, fp, err := Preview(p)
	if err != nil {
		t.Fatal(err)
	}
	diff := ApprovedChange{Schema: "waf-profile-change/v1", Service: p.Service, BaseVersion: 0, NextVersion: 1, AddException: p.exception()}
	d, _ := canonical(diff)
	a, _ := canonical(ApprovedArtifact{Proposal: p, Diff: diff})
	g := ApprovalGrant{Schema: "waf-profile-approval/v1", Audience: "test-instance", Fingerprint: fp, DiffHash: digest("waf-profile-change/v1\n", d), Nonce: "1234567890abcdef1234567890abcdef", Expires: now.Unix() + 3600, IssueNumber: 1}
	gb, _ := canonical(g)
	env, _ := canonical(ApprovalEnvelope{Grant: g, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte("waf-profile-approval/v1\n"), gb...)))})
	// Reviewer-owned identity is in the exact approved baseline; no outbound
	// proposal can claim a homepage or a marketing name. A zero-version entry is
	// a metadata-only seed, never an installable profile.
	seed := profiles.Profile{SchemaVersion: 1, ID: p.Service, Version: 0, Name: "New Service", Homepage: "https://service.example", Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: []profiles.Exception{}}
	base, _ := canonical(Catalogue{Schema: CatalogueSchema, Version: 0, Profiles: []profiles.Profile{seed}})
	out, err := PrepareCatalogue(base, a, env, SHA256(base), g.Audience, selfPublished("approver", key), 1, now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ValidateCataloguePayload(out, now)
	if err != nil || len(c.Profiles) != 1 || c.Profiles[0].Version != 1 || len(c.Profiles[0].Exceptions) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	// A truly empty baseline requires a separately supplied reviewed identity.
	empty, _ := canonical(Catalogue{Schema: CatalogueSchema, Version: 0, Profiles: []profiles.Profile{}})
	if _, err = PrepareCatalogue(empty, a, env, SHA256(empty), g.Audience, selfPublished("approver", key), 1, now); err == nil {
		t.Fatal("invented identity")
	}
	out, err = PrepareCatalogue(empty, a, env, SHA256(empty), g.Audience, selfPublished("approver", key), 1, now, seed)
	if err != nil {
		t.Fatal("new service from empty baseline", err)
	}
	c, err = ValidateCataloguePayload(out, now)
	if err != nil || c.Profiles[0].Name != seed.Name || c.Profiles[0].Version != 1 {
		t.Fatalf("%+v %v", c, err)
	}
}
