package community

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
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

// ValidateCataloguePayload checks the payload rules of a catalogue, including
// the shape of its publisher list (the signatures are checked by the
// verifier, which knows the root keys).
func ValidateCataloguePayload(payload []byte, now time.Time) (Catalogue, error) {
	c, err := validateCatalogue(payload, now)
	if err == nil && !c.Publishers.wellFormed() {
		return Catalogue{}, ErrCatalogue
	}
	return c, err
}

// validateCatalogue checks everything but the publisher list: a preview of a
// change is never signed and may have none yet.
func validateCatalogue(payload []byte, now time.Time) (Catalogue, error) {
	var c Catalogue
	if strictJSON(payload, &c, MaxCatalogueBytes) != nil {
		return Catalogue{}, ErrCatalogue
	}
	if c.Schema != CatalogueSchema || c.Version < 1 || c.Version > 1000000000 || c.IssuedAt <= 0 || c.IssuedAt > now.Unix() || c.Profiles == nil || len(c.Profiles) > 64 {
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
	if len(c.Withdrawn) > MaxWithdrawals {
		return Catalogue{}, ErrCatalogue
	}
	// Optional fields are left out when empty (the published form); an empty
	// value or null spelled out is refused, as the community service refuses it.
	var raw struct {
		Withdrawn *[]map[string]json.RawMessage `json:"withdrawn"`
	}
	var top map[string]json.RawMessage
	var entries struct {
		Profiles []struct {
			Exceptions []map[string]json.RawMessage `json:"exceptions"`
		} `json:"profiles"`
	}
	var keys struct {
		Profiles []map[string]json.RawMessage `json:"profiles"`
	}
	if json.Unmarshal(payload, &raw) != nil || json.Unmarshal(payload, &top) != nil || json.Unmarshal(payload, &entries) != nil || json.Unmarshal(payload, &keys) != nil {
		return Catalogue{}, ErrCatalogue
	}
	// A catalogue entry never names a CRS package, not even an empty one, and
	// its lines carry no media type and no empty protocol variant (the
	// community service refuses these keys the same way).
	for i, p := range keys.Profiles {
		if _, ok := p["crs_plugin"]; ok {
			return Catalogue{}, ErrCatalogue
		}
		for _, e := range entries.Profiles[i].Exceptions {
			if _, ok := e["media_type"]; ok {
				return Catalogue{}, ErrCatalogue
			}
			if v, ok := e["protocol"]; ok && (string(v) == `""` || string(v) == "null") {
				return Catalogue{}, ErrCatalogue
			}
		}
	}
	if v, ok := top["withdrawn"]; ok && (raw.Withdrawn == nil || len(*raw.Withdrawn) == 0 || string(v) == "null") {
		return Catalogue{}, ErrCatalogue
	}
	if raw.Withdrawn != nil {
		for _, w := range *raw.Withdrawn {
			for _, k := range []string{"argument", "protocol"} {
				if v, ok := w[k]; ok && (string(v) == `""` || string(v) == "null") {
					return Catalogue{}, ErrCatalogue
				}
			}
		}
	}
	// The same line twice is refused, also with two different reasons.
	seen := map[string]bool{}
	for _, w := range c.Withdrawn {
		line := w
		line.Reason = ""
		key, _ := canonical(line)
		if !w.valid() || seen[string(key)] {
			return Catalogue{}, ErrCatalogue
		}
		seen[string(key)] = true
	}
	return c, nil
}

// PrepareCatalogue adds one approved line to the baseline and carries the
// publisher list into the new catalogue. The approval must be signed by a key
// on that list (publishers is checked against the root key by the caller).
func PrepareCatalogue(baseline, artifact, approval []byte, baselineHash, audience string, publishers PublisherEnvelope, version int64, now time.Time, identity ...profiles.Profile) ([]byte, error) {
	bad := errors.New("catalogue preparation rejected: verify the exact baseline, signed approval, audience, publisher list and supported runtime scope")
	keys, ok := publishers.List.keys()
	if baselineHash != SHA256(baseline) || audience == "" || !ok || !publishers.wellFormed() {
		return nil, bad
	}
	var base Catalogue
	if strictJSON(baseline, &base, MaxCatalogueBytes) != nil || base.Schema != CatalogueSchema || base.Profiles == nil || len(base.Profiles) > 64 || version <= base.Version || publishers.List.Version < base.Publishers.List.Version {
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
	if err != nil || !slices.ContainsFunc(slices.Collect(maps.Values(keys)), func(k ed25519.PublicKey) bool {
		return ed25519.Verify(k, append([]byte("waf-profile-approval/v1\n"), grant...), sig)
	}) {
		return nil, bad
	}
	if !addApproved(&base, a, identity) {
		return nil, bad
	}
	base.Version, base.IssuedAt, base.Publishers = version, now.Unix(), publishers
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

// addApproved adds the approved line of a to base: to the service's entry, as a
// new entry above the bundled version, or (with identity) as a new service. It
// refuses a line the plugin or the entry already holds and a newer base version
// than known.
func addApproved(base *Catalogue, a ApprovedArtifact, identity []profiles.Profile) bool {
	// Entries only ever grow by approved additions, so an addition proposed
	// against an older version of the same entry still applies to the current one.
	// For an app the plugin bundles the entry holds additions only: the bundled
	// lines stay in the plugin (OfferedProfile) and are never copied here.
	bundled, isBundled := profiles.Get(a.Proposal.Service)
	add := a.Diff.AddException
	if isBundled && !slices.Equal(uncovered(bundled, add).Rules, add.Rules) {
		return false // the plugin already ships (part of) this line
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
			return false // a newer base than known, or the entry already holds (part of) this line
		}
		found = true
		p.Version = top + 1
		p.Exceptions = append(p.Exceptions, add)
		base.Profiles[i] = p
	}
	if !found && isBundled {
		if len(identity) > 0 || a.Proposal.ProfileVersion > bundled.Version {
			return false
		}
		base.Profiles = append(base.Profiles, profiles.Profile{SchemaVersion: 1, ID: bundled.ID, Name: bundled.Name, Version: bundled.Version + 1, Homepage: bundled.Homepage, Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: []profiles.Exception{add}})
		found = true
	}
	if !found {
		if a.Proposal.ProfileVersion != 0 || len(identity) != 1 {
			return false
		}
		p := identity[0]
		if p.ID != a.Proposal.Service || p.Version != 0 || len(p.Exceptions) != 0 || p.CRSPlugin != "" || len(p.Detect.Paths) != 0 || len(p.Detect.Ports) != 0 || string(p.Methods) != `"website"` {
			return false
		}
		p.Version = 1
		p.Exceptions = []profiles.Exception{a.Diff.AddException}
		base.Profiles = append(base.Profiles, p)
	} else if len(identity) > 0 {
		return false
	}
	slices.SortFunc(base.Profiles, func(a, b profiles.Profile) int { return strings.Compare(a.ID, b.ID) })
	return true
}

// WithdrawLine prepares the next catalogue with w withdrawn: the rules of w
// leave the matching line of the service's entry (whose version then moves on,
// so the next update removes them where it is applied), and w joins the
// withdrawn list, which makes every plugin show the hosts that still have the
// line as a removal task. For a line the plugin ships itself only the task
// exists: the next plugin release has to drop the line, and applying an app
// update before that brings it back (and with it the task).
func WithdrawLine(baseline []byte, baselineHash string, w Withdrawal, publishers PublisherEnvelope, version int64, now time.Time) ([]byte, error) {
	bad := errors.New("withdrawal rejected: verify the exact baseline, the line, its reason and the publisher list")
	var base Catalogue
	if baselineHash != SHA256(baseline) || strictJSON(baseline, &base, MaxCatalogueBytes) != nil || base.Schema != CatalogueSchema || base.Profiles == nil || version <= base.Version || !w.valid() || !publishers.wellFormed() || publishers.List.Version < base.Publishers.List.Version {
		return nil, bad
	}
	for _, old := range base.Withdrawn {
		if old.Service == w.Service && old.Method == w.Method && old.Path == w.Path && old.Argument == w.Argument && old.Protocol == w.Protocol && slices.Equal(old.Rules, w.Rules) {
			return nil, errors.New("this line is already withdrawn")
		}
	}
	kept := base.Profiles[:0]
	for _, p := range base.Profiles {
		if p.ID == w.Service {
			changed := false
			lines := []profiles.Exception{}
			for _, e := range p.Exceptions {
				if e.Method == w.Method && e.Path == w.Path && e.Argument == w.Argument && e.Protocol == w.Protocol {
					rest := slices.DeleteFunc(slices.Clone(e.Rules), func(id int) bool { return slices.Contains(w.Rules, id) })
					if len(rest) != len(e.Rules) {
						changed = true
						if len(rest) == 0 {
							continue
						}
						e.Rules = rest
					}
				}
				lines = append(lines, e)
			}
			if changed {
				p.Exceptions, p.Version = lines, p.Version+1
			}
			// An entry without lines stays (its version moves on): every plugin
			// pins the version it saw, and an approval later continues above it.
		}
		kept = append(kept, p)
	}
	base.Profiles = kept
	base.Withdrawn = append(base.Withdrawn, w)
	base.Version, base.IssuedAt, base.Publishers = version, now.Unix(), publishers
	payload, err := canonical(base)
	if err != nil {
		return nil, bad
	}
	if _, err = ValidateCataloguePayload(payload, now); err != nil {
		return nil, bad
	}
	return payload, nil
}

// SignCatalogue signs only the full payload whose ordinary SHA-256 the operator
// explicitly approved, with a key the payload's publisher list names under
// keyID. It does not publish, deploy, fetch or install anything.
func SignCatalogue(payload []byte, approvedHash, keyID string, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if approvedHash != SHA256(payload) || len(key) != ed25519.PrivateKeySize {
		return nil, ErrCatalogue
	}
	c, err := ValidateCataloguePayload(payload, now)
	if err != nil {
		return nil, err
	}
	if c.Publishers.List.Publishers[keyID] != base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) {
		return nil, errors.New("the catalogue's publisher list does not name this key under this key id")
	}
	return ed25519.Sign(key, append([]byte(CatalogueSchema+"\n"), payload...)), nil
}

// CanonicalJSON is limited to this protocol's integer/ASCII schemas.
func CanonicalJSON(v any) ([]byte, error) { return canonical(v) }
