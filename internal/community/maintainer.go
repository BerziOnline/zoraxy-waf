package community

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
)

// Maintainer side of the intake. The broker writes an approval challenge into
// every intake issue; the reviewer approves or rejects exactly that proposal
// offline on their own device, where the approval key stays. The bytes are the
// same as community-broker/tools/sign-approval.mjs and sign-rejection.mjs
// produce (community/testdata/maintainer-signatures.json pins both).

// Challenge is the approval challenge of one intake issue.
type Challenge struct {
	Schema      string `json:"schema"`
	Audience    string `json:"audience"`
	Fingerprint string `json:"fingerprint"`
	DiffHash    string `json:"diff_hash"`
	Nonce       string `json:"nonce"`
	Expires     int64  `json:"expires"`
}

var (
	audienceRE = regexp.MustCompile(`^[a-z0-9-]{8,64}$`)
	hex32RE    = regexp.MustCompile(`^[a-f0-9]{32}$`)
	hex64RE    = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func parseChallenge(b []byte) (Challenge, bool) {
	var c Challenge
	ok := strictJSON(b, &c, 4096) == nil && c.Schema == "waf-profile-approval/v1" && audienceRE.MatchString(c.Audience) &&
		hex64RE.MatchString(c.Fingerprint) && hex64RE.MatchString(c.DiffHash) && hex32RE.MatchString(c.Nonce)
	return c, ok
}

// checkArtifact: the artifact is a valid proposal with exactly the change it
// asks for; returns the proposal fingerprint and the canonical change.
func checkArtifact(artifact []byte) (ApprovedArtifact, string, []byte, error) {
	var a ApprovedArtifact
	if strictJSON(artifact, &a, 8192) != nil {
		return a, "", nil, errors.New("the artifact is not a community proposal with its exact change")
	}
	wire, fp, err := Preview(a.Proposal)
	own, _ := canonical(a.Proposal)
	if err != nil || !bytes.Equal(wire, own) {
		return a, "", nil, errors.New("the proposal in the artifact is not valid")
	}
	change, _ := canonical(a.Diff)
	want, _ := canonical(ApprovedChange{Schema: "waf-profile-change/v1", Service: a.Proposal.Service, BaseVersion: a.Proposal.ProfileVersion, NextVersion: a.Proposal.ProfileVersion + 1, AddException: a.Proposal.exception()})
	if !bytes.Equal(change, want) {
		return a, "", nil, errors.New("the change in the artifact is not the change the proposal asks for")
	}
	return a, fp, change, nil
}

// CheckApprovalRequest verifies that challenge belongs to exactly this artifact
// (proposal fingerprint and change hash) and has not expired.
func CheckApprovalRequest(artifact, challenge []byte, now time.Time) (ApprovedArtifact, Challenge, error) {
	a, fp, change, err := checkArtifact(artifact)
	if err != nil {
		return a, Challenge{}, err
	}
	c, ok := parseChallenge(challenge)
	if !ok {
		return a, c, errors.New("the challenge is not an approval challenge")
	}
	if c.Expires <= now.Unix() {
		return a, c, errors.New("the challenge has expired: the broker writes a new one when the proposal is sent again")
	}
	if c.Fingerprint != fp || c.DiffHash != digest("waf-profile-change/v1\n", change) {
		return a, c, errors.New("the challenge belongs to another proposal or change")
	}
	return a, c, nil
}

// SignApproval signs the approval of one intake issue. approvedDiffHash is the
// reviewer's explicit confirmation of the change they read.
func SignApproval(artifact, challenge []byte, issue int, approvedDiffHash string, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	_, c, err := CheckApprovalRequest(artifact, challenge, now)
	if err != nil {
		return nil, err
	}
	if approvedDiffHash != c.DiffHash {
		return nil, errors.New("the approved hash is not the hash of this change")
	}
	return signGrant("waf-profile-approval/v1", ApprovalGrant{Schema: c.Schema, Audience: c.Audience, Fingerprint: c.Fingerprint, DiffHash: c.DiffHash, Nonce: c.Nonce, Expires: c.Expires, IssueNumber: issue}, key)
}

// SignRejection signs the rejection of one intake issue; the broker then
// deletes the proposal text from the issue and frees its slot. It is bound to
// the challenge's nonce and valid as long as the challenge (so it does not have
// to be sent within minutes), and at least seven days from signing: the answer
// travels as a file, and a proposal past its deadline can still be removed.
// Replay is bound by the nonce; the record is deleted once rejected.
func SignRejection(challenge []byte, issue int, fingerprint string, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	c, ok := parseChallenge(challenge)
	if !ok || c.Fingerprint != fingerprint {
		return nil, errors.New("the challenge does not belong to the proposal you reviewed")
	}
	return signGrant("waf-profile-rejection/v1", ApprovalGrant{Schema: "waf-profile-rejection/v1", Audience: c.Audience, Fingerprint: c.Fingerprint, DiffHash: c.DiffHash, Nonce: c.Nonce, Expires: max(c.Expires, now.Unix()+RejectionWindow), IssueNumber: issue}, key)
}

// RejectionWindow is the least time a signed rejection stays valid.
const RejectionWindow = 7 * 24 * 3600

func signGrant(domain string, g ApprovalGrant, key ed25519.PrivateKey) ([]byte, error) {
	if g.IssueNumber < 1 || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("issue number and Ed25519 key required")
	}
	b, err := canonical(g)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(key, append([]byte(domain+"\n"), b...))
	return canonical(ApprovalEnvelope{Grant: g, Signature: base64.StdEncoding.EncodeToString(sig)})
}

// PreviewAddition returns the catalogue that approving artifact would lead to
// on top of current (empty: nothing published yet), so the reviewer sees the
// field totals and the attack test before signing the approval. It returns the
// parsed catalogue, never payload bytes: a preview is not signable (a new
// service carries a placeholder name and homepage until the catalogue is
// prepared with the reviewed ones).
func PreviewAddition(current, artifact []byte, now time.Time) (Catalogue, error) {
	base := Catalogue{Schema: CatalogueSchema, Profiles: []profiles.Profile{}}
	if len(current) > 0 && (strictJSON(current, &base, MaxCatalogueBytes) != nil || base.Schema != CatalogueSchema || base.Profiles == nil) {
		return Catalogue{}, errors.New("the current catalogue is not readable")
	}
	a, _, _, err := checkArtifact(artifact)
	if err != nil {
		return Catalogue{}, err
	}
	var identity []profiles.Profile
	_, bundled := profiles.Get(a.Proposal.Service)
	listed := slices.ContainsFunc(base.Profiles, func(p profiles.Profile) bool { return p.ID == a.Proposal.Service })
	if !bundled && !listed {
		identity = []profiles.Profile{{SchemaVersion: 1, ID: a.Proposal.Service, Name: a.Proposal.Service, Homepage: "https://example.invalid", Detect: profiles.Detect{Paths: []string{}}, Methods: []byte(`"website"`), Exceptions: []profiles.Exception{}}}
	}
	if !addApproved(&base, a, identity) {
		return Catalogue{}, errors.New("the catalogue already holds this line, or the proposal names a version the catalogue does not have")
	}
	base.Version, base.IssuedAt = base.Version+1, now.Unix()-1
	b, err := canonical(base)
	if err != nil {
		return Catalogue{}, err
	}
	return validateCatalogue(b, now)
}
