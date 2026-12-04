package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/profiles"
)

func TestNewServiceCLIAndExactPayloadSigning(t *testing.T) {
	dir := t.TempDir()
	// The CLI creates issued_at later than this setup timestamp. Keep them
	// deliberately in different seconds to catch stale-clock validation.
	now := time.Now().Add(-time.Second)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	p := community.Proposal{Schema: community.ProposalSchema, Service: "new-service", Kind: "exception", Rules: []int{942100}, TargetClass: "sqli", Argument: "json.message", Method: "POST", Path: "/api/*/posts"}
	_, fp, err := community.Preview(p)
	if err != nil {
		t.Fatal(err)
	}
	change := community.ApprovedChange{Schema: "waf-profile-change/v1", Service: p.Service, NextVersion: 1, AddException: profiles.Exception{Rules: p.Rules, Method: p.Method, Path: p.Path, Argument: p.Argument, TargetClass: p.TargetClass, Reason: "This narrowly scoped exception requires explicit administrator review."}}
	diff, _ := community.CanonicalJSON(change)
	artifact, _ := community.CanonicalJSON(community.ApprovedArtifact{Proposal: p, Diff: change})
	grant := community.ApprovalGrant{Schema: "waf-profile-approval/v1", Audience: "test-instance", Fingerprint: fp, DiffHash: community.SHA256(append([]byte("waf-profile-change/v1\n"), diff...)), Nonce: "1234567890abcdef1234567890abcdef", Expires: now.Unix() + 3600, IssueNumber: 1}
	gb, _ := community.CanonicalJSON(grant)
	approval, _ := community.CanonicalJSON(community.ApprovalEnvelope{Grant: grant, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte("waf-profile-approval/v1\n"), gb...)))})
	baseline, _ := community.CanonicalJSON(community.Catalogue{Schema: community.CatalogueSchema, Profiles: []profiles.Profile{}})
	put := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	out := filepath.Join(dir, "candidate.json")
	args := []string{"prepare", "-input", put("baseline.json", baseline), "-approve-sha256", community.SHA256(baseline), "-artifact", put("artifact.json", artifact), "-approval", put("approval.json", approval), "-audience", grant.Audience, "-key", put("approval-public", []byte(base64.StdEncoding.EncodeToString(pub))), "-version", "1", "-expires", strconv.FormatInt(now.Unix()+3600, 10), "-out", out, "-name", "New Service", "-homepage", "https://service.example"}
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	c, err := community.ValidateCataloguePayload(payload, time.Now())
	if err != nil || len(c.Profiles) != 1 || c.Profiles[0].Version != 1 || c.Profiles[0].Name != "New Service" {
		t.Fatalf("%+v %v", c, err)
	}
	if err := run(args); err == nil {
		t.Fatal("overwrote output")
	}
	_, signingKey, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(signingKey)
	headerFile := filepath.Join(dir, "headers.json")
	if err := run([]string{"sign", "-input", out, "-approve-sha256", community.SHA256(payload), "-key", put("catalogue-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "-key-id", "test-key", "-out", headerFile}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(headerFile)
	var h map[string]string
	if json.Unmarshal(raw, &h) != nil {
		t.Fatal("headers")
	}
	sig, err := base64.StdEncoding.DecodeString(h["X-WAF-Catalogue-Signature"])
	if err != nil || !ed25519.Verify(signingKey.Public().(ed25519.PublicKey), append([]byte(community.CatalogueSchema+"\n"), payload...), sig) {
		t.Fatal("invalid CLI signature")
	}
}
