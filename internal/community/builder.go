package community

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
)

// Catalogue preparation is offline. An intake approval authorizes one exact
// addition, not its baseline nor the final replacement catalogue. Those require
// separate operator hashes before preparation and signing respectively.
type ApprovedChange struct {
	Schema       string             `json:"schema"`
	Service      string             `json:"service"`
	BaseVersion  int                `json:"base_version"`
	NextVersion  int                `json:"next_version"`
	AddException profiles.Exception `json:"add_exception"`
}
type ApprovedArtifact struct {
	Proposal Proposal       `json:"proposal"`
	Diff     ApprovedChange `json:"diff"`
}
type ApprovalGrant struct {
	Schema      string `json:"schema"`
	Audience    string `json:"audience"`
	Fingerprint string `json:"fingerprint"`
	DiffHash    string `json:"diff_hash"`
	Nonce       string `json:"nonce"`
	Expires     int64  `json:"expires"`
	IssueNumber int    `json:"issue_number"`
}
type ApprovalEnvelope struct {
	Grant     ApprovalGrant `json:"grant"`
	Signature string        `json:"signature"`
}

func SHA256(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func ValidateCataloguePayload(payload []byte, now time.Time) (Catalogue, error) {
	var c Catalogue
	if strictJSON(payload, &c, MaxCatalogueBytes) != nil {
		return Catalogue{}, ErrCatalogue
	}
	if c.Schema != CatalogueSchema || c.Version < 1 || c.Version > 1000000000 || c.IssuedAt <= 0 || c.IssuedAt > now.Unix() || c.ExpiresAt <= now.Unix() || c.ExpiresAt-c.IssuedAt > 30*86400 || c.Profiles == nil || len(c.Profiles) > 64 {
		return Catalogue{}, ErrCatalogue
	}
	prev := ""
	for _, p := range c.Profiles {
		if p.ID <= prev || !validCatalogueProfile(p) {
			return Catalogue{}, ErrCatalogue
		}
		prev = p.ID
		// An entry for a bundled app at or below this build's version is
		// already shipped (OfferedProfile offers nothing); it stays valid for
		// older builds and does not invalidate the other entries.
	}
	return c, nil
}

func PrepareCatalogue(baseline, artifact, approval []byte, baselineHash, audience string, approvalKey ed25519.PublicKey, version int64, now time.Time, expires int64, identity ...profiles.Profile) ([]byte, error) {
	bad := errors.New("catalogue preparation rejected: verify the exact baseline, signed approval, audience, expiry and supported runtime scope")
	if baselineHash != SHA256(baseline) || audience == "" || len(approvalKey) != ed25519.PublicKeySize {
		return nil, bad
	}
	var base Catalogue
	if strictJSON(baseline, &base, MaxCatalogueBytes) != nil || base.Schema != CatalogueSchema || base.Profiles == nil || len(base.Profiles) > 64 || version <= base.Version {
		return nil, bad
	}
	var a ApprovedArtifact
	var env ApprovalEnvelope
	if strictJSON(artifact, &a, 8192) != nil || strictJSON(approval, &env, 4096) != nil {
		return nil, bad
	}
	_, fp, err := Preview(a.Proposal)
	if err != nil {
		return nil, bad
	}
	expected := ApprovedChange{Schema: "waf-profile-change/v1", Service: a.Proposal.Service, BaseVersion: a.Proposal.ProfileVersion, NextVersion: a.Proposal.ProfileVersion + 1, AddException: a.Proposal.exception()}
	diff, _ := canonical(a.Diff)
	want, _ := canonical(expected)
	if string(diff) != string(want) {
		return nil, bad
	}
	g := env.Grant
	nonce, err := hex.DecodeString(g.Nonce)
	if err != nil || len(nonce) != 16 || g.Schema != "waf-profile-approval/v1" || g.Audience != audience || g.Expires <= now.Unix() || g.IssueNumber < 1 || g.Fingerprint != fp || g.DiffHash != digest("waf-profile-change/v1\n", diff) {
		return nil, bad
	}
	grant, _ := canonical(g)
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil || !ed25519.Verify(approvalKey, append([]byte("waf-profile-approval/v1\n"), grant...), sig) {
		return nil, bad
	}
	// Entries only ever grow by approved additions, so an addition proposed
	// against an older version of the same entry still applies to the current one.
	// For an app the plugin bundles the entry holds additions only: the bundled
	// lines stay in the plugin (OfferedProfile) and are never copied here.
	bundled, isBundled := profiles.Get(a.Proposal.Service)
	add := a.Diff.AddException
	if isBundled && !slices.Equal(uncovered(bundled, add).Rules, add.Rules) {
		return nil, bad // the plugin already ships (part of) this line
	}
	found := false
	for i, p := range base.Profiles {
		if p.ID != a.Proposal.Service {
			continue
		}
		// The entry is offered above the bundled version only (OfferedProfile), so a
		// bundled app's entry continues above whichever of the two is higher.
		top := p.Version
		if isBundled {
			top = max(top, bundled.Version)
		}
		if found || a.Proposal.ProfileVersion > top || !slices.Equal(uncovered(profiles.Profile{Exceptions: p.Exceptions}, add).Rules, add.Rules) {
			return nil, bad // a newer base than known, or the entry already holds (part of) this line
		}
		found = true
		p.Version = top + 1
		p.Exceptions = append(p.Exceptions, add)
		base.Profiles[i] = p
	}
	if !found && isBundled {
		if len(identity) > 0 || a.Proposal.ProfileVersion > bundled.Version {
			return nil, bad
		}
		base.Profiles = append(base.Profiles, profiles.Profile{SchemaVersion: 1, ID: bundled.ID, Name: bundled.Name, Version: bundled.Version + 1, Homepage: bundled.Homepage, Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: []profiles.Exception{add}})
		found = true
	}
	if !found {
		if a.Proposal.ProfileVersion != 0 || len(identity) != 1 {
			return nil, bad
		}
		p := identity[0]
		if p.ID != a.Proposal.Service || p.Version != 0 || len(p.Exceptions) != 0 || p.CRSPlugin != "" || len(p.Detect.Paths) != 0 || len(p.Detect.Ports) != 0 || string(p.Methods) != `"website"` {
			return nil, bad
		}
		p.Version = 1
		p.Exceptions = []profiles.Exception{a.Diff.AddException}
		base.Profiles = append(base.Profiles, p)
	} else if len(identity) > 0 {
		return nil, bad
	}
	base.Version, base.IssuedAt, base.ExpiresAt = version, now.Unix(), expires
	slices.SortFunc(base.Profiles, func(a, b profiles.Profile) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	payload, err := canonical(base)
	if err != nil {
		return nil, bad
	}
	if _, err = ValidateCataloguePayload(payload, now); err != nil {
		return nil, err
	}
	return payload, nil
}

// SignCatalogue signs only the full payload whose ordinary SHA-256 the operator
// explicitly approved. It does not publish, deploy, fetch or install anything.
func SignCatalogue(payload []byte, approvedHash string, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if approvedHash != SHA256(payload) || len(key) != ed25519.PrivateKeySize {
		return nil, ErrCatalogue
	}
	if _, err := ValidateCataloguePayload(payload, now); err != nil {
		return nil, err
	}
	return ed25519.Sign(key, append([]byte(CatalogueSchema+"\n"), payload...)), nil
}

// CanonicalJSON is limited to this protocol's integer/ASCII schemas.
func CanonicalJSON(v any) ([]byte, error) { return canonical(v) }
