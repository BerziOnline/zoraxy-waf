package community

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"sync"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
)

const MaxCatalogueBytes = 256 * 1024
const CatalogueSchema = "waf-profile-catalogue/v1"

var ErrCatalogue = errors.New("untrusted or unsupported community catalogue")
var ErrRollback = errors.New("community catalogue rollback or equivocation")

type Catalogue struct {
	Schema    string             `json:"schema"`
	Version   int64              `json:"version"`
	IssuedAt  int64              `json:"issued_at"`
	ExpiresAt int64              `json:"expires_at"`
	Profiles  []profiles.Profile `json:"profiles"`
}
type profilePin struct {
	Version int    `json:"version"`
	Digest  string `json:"digest"`
}
type catalogueState struct {
	Schema  string                `json:"schema"`
	Version int64                 `json:"version"`
	Digest  string                `json:"digest"`
	Pins    map[string]profilePin `json:"pins"`
}
type CatalogueVerifier struct {
	mu     sync.Mutex
	store  *diskStore
	state  catalogueState
	keys   map[string]ed25519.PublicKey
	floor  int64
	now    func() time.Time
	closed bool
}

// Keys are out-of-band public trust anchors. The catalogue cannot install keys.
// A release may supply a current and next key; never download a key from payload.
func OpenCatalogueVerifier(path string, keys map[string]ed25519.PublicKey, minVersion int64) (*CatalogueVerifier, error) {
	if len(keys) < 1 || len(keys) > 2 || minVersion < 1 {
		return nil, ErrCatalogue
	}
	clone := map[string]ed25519.PublicKey{}
	for id, key := range keys {
		if !profiles.ValidID(id) || len(key) != ed25519.PublicKeySize {
			return nil, ErrCatalogue
		}
		clone[id] = append(ed25519.PublicKey{}, key...)
	}
	store, err := openStore(path)
	if err != nil {
		return nil, err
	}
	v := &CatalogueVerifier{store: store, keys: clone, floor: minVersion, now: time.Now, state: catalogueState{Schema: "waf-profile-catalogue-state/v1", Pins: map[string]profilePin{}}}
	b, err := store.read(32768)
	if err == nil && b != nil {
		v.state = catalogueState{}
		err = strictJSON(b, &v.state, 32768)
		if err == nil && (v.state.Schema != "waf-profile-catalogue-state/v1" || v.state.Version < 1 || len(v.state.Digest) != 64 || len(v.state.Pins) > 64 || v.state.Pins == nil) {
			err = ErrStore
		}
		for id, p := range v.state.Pins {
			if !profiles.ValidID(id) || p.Version < 1 || len(p.Digest) != 64 {
				err = ErrStore
			}
		}
	}
	if err != nil {
		store.close()
		return nil, ErrStore
	}
	return v, nil
}
func (v *CatalogueVerifier) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil
	}
	v.closed = true
	return v.store.close()
}

// VerifyAndRemember returns DATA for an update notice, not host configuration.
// The high-water marks are persisted before returning any accepted catalogue.
// Identical re-downloads are allowed; same-version different bytes are not.
func (v *CatalogueVerifier) VerifyAndRemember(payload []byte, keyID string, signature []byte) (Catalogue, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	bad := Catalogue{}
	if v.closed || len(payload) > MaxCatalogueBytes || len(signature) != ed25519.SignatureSize {
		return bad, ErrCatalogue
	}
	key := v.keys[keyID]
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte(CatalogueSchema+"\n"), payload...), signature) {
		return bad, ErrCatalogue
	}
	c, err := ValidateCataloguePayload(payload, v.now())
	if err != nil {
		return bad, err
	}
	dh := digest(CatalogueSchema+"\n", payload)
	if c.Version < v.floor || c.Version < v.state.Version || (c.Version == v.state.Version && dh != v.state.Digest) {
		return bad, ErrRollback
	}
	pins := map[string]profilePin{}
	for id, p := range v.state.Pins {
		pins[id] = p
	}
	for _, p := range c.Profiles {
		b, err := canonical(p)
		if err != nil {
			return bad, ErrCatalogue
		}
		hash := digest("waf-profile/v1\n", b)
		old, exists := pins[p.ID]
		if exists && (p.Version < old.Version || (p.Version == old.Version && hash != old.Digest)) {
			return bad, ErrRollback
		}
		pins[p.ID] = profilePin{Version: p.Version, Digest: hash}
	}
	if len(pins) > 64 {
		return bad, ErrCatalogue
	}
	if c.Version > v.state.Version {
		state := catalogueState{Schema: v.state.Schema, Version: c.Version, Digest: dh, Pins: pins}
		if err := v.store.write(state, 32768); err != nil {
			return bad, err
		}
		v.state = state
	}
	return c, nil
}
func validCatalogueProfile(p profiles.Profile) bool {
	if !serviceRX.MatchString(p.ID) || PrivateComponent(p.ID) || p.CRSPlugin != "" || p.Version < 1 || p.Version > 1000000 || len(p.Exceptions) > 32 || len(p.Detect.Paths) > 0 || len(p.Detect.Ports) > 0 || string(p.Methods) != `"website"` {
		return false
	}
	// Do not replace this with a duplicated subset of the runtime gate.
	if p.Validate() != nil {
		return false
	}
	for _, e := range p.Exceptions {
		q := Proposal{Schema: ProposalSchema, Service: p.ID, ProfileVersion: p.Version - 1, Kind: "exception", Rules: e.Rules, TargetClass: e.TargetClass, Protocol: e.Protocol, MediaType: e.MediaType, Argument: e.Argument, Method: e.Method, Path: e.Path}
		if q.Validate() != nil {
			return false
		}
	}
	return true
}

// OfferedProfile is what a catalogue entry offers to this plugin build. For an
// app the plugin bundles, the entry carries only reviewed additions: the offer is
// the bundled profile plus those lines, with the plugin's own methods, detection
// and CRS package, at the entry's version. An entry at or below the bundled
// version is already part of this build and offers nothing. A service the plugin
// does not bundle is offered as published.
func OfferedProfile(p profiles.Profile) (profiles.Profile, bool) {
	bundled, ok := profiles.Get(p.ID)
	if !ok {
		return p, true
	}
	if p.Version <= bundled.Version {
		return profiles.Profile{}, false
	}
	out := bundled
	out.Version = p.Version
	out.Exceptions = slices.Clone(bundled.Exceptions)
	for _, e := range p.Exceptions {
		if rest := uncovered(bundled, e); len(rest.Rules) > 0 {
			out.Exceptions = append(out.Exceptions, rest)
		}
	}
	// Offer only what Apply accepts: the merged profile carries the bundled name,
	// which the stored reasons include.
	if out.Validate() != nil {
		return profiles.Profile{}, false
	}
	return out, true
}

// uncovered returns e without the rules a bundled line already switches off for
// the same method, path, field and protocol variant (a secret field: all rules).
func uncovered(bundled profiles.Profile, e profiles.Exception) profiles.Exception {
	e.Rules = slices.Clone(e.Rules)
	for _, b := range bundled.Exceptions {
		if b.Method != e.Method || b.Path != e.Path || b.Argument != e.Argument || b.Protocol != e.Protocol {
			continue
		}
		if b.TargetClass == profiles.ClassSecret {
			e.Rules = nil
			break
		}
		e.Rules = slices.DeleteFunc(e.Rules, func(r int) bool { return slices.Contains(b.Rules, r) })
	}
	return e
}
