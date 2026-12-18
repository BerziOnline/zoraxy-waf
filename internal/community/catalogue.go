package community

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"zoraxy-waf-plugin/internal/profiles"
)

const MaxCatalogueBytes = 256 * 1024

// CatalogueSchema v2: signed by a key from the root-signed publisher list it
// carries, and valid until a newer catalogue replaces it (v1 expired after 30
// days and was signed by a key pinned in every installation).
const CatalogueSchema = "waf-profile-catalogue/v2"

var ErrCatalogue = errors.New("untrusted or unsupported community catalogue")
var ErrRollback = errors.New("community catalogue rollback or equivocation")

type Catalogue struct {
	Schema   string             `json:"schema"`
	Version  int64              `json:"version"`
	IssuedAt int64              `json:"issued_at"`
	Profiles []profiles.Profile `json:"profiles"`
	// Publishers: the keys that may sign this catalogue, signed by the root
	// key the plugin pins. Left out only in a preview, which is never signed.
	Publishers PublisherEnvelope `json:"publishers,omitzero"`
	// Withdrawn lines: published (or shipped) profile lines found to be wrong
	// later. Removing a line from a later version does not reach hosts that
	// applied it; this list makes every plugin warn on such hosts and offer
	// to remove the line with one click. It never removes anything itself.
	Withdrawn []Withdrawal `json:"withdrawn,omitempty"`
}

// Withdrawal names one withdrawn line of a service profile: the rules it
// switched off for a method, path and field, and why it was withdrawn. A line
// the plugin ships can carry more rules than a community line (up to 64).
type Withdrawal struct {
	Service  string `json:"service"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	Argument string `json:"argument,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Rules    []int  `json:"rules"`
	Reason   string `json:"reason"`
}

// MaxWithdrawals bounds the list. The rules match the community service's
// catalogue check (community-broker/src/catalogue.mjs); both run the shared
// vectors in community/testdata/withdrawals.json.
const MaxWithdrawals = 64

var withdrawalMethod = regexp.MustCompile(`^[A-Z]{1,16}$`)

// printable: visible ASCII only (no space, no control or other character), the
// same class on both sides of the shared vectors.
func printable(s string, max int, optional bool) bool {
	if s == "" {
		return optional
	}
	return len(s) <= max && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x21 || r > 0x7e })
}

func (w Withdrawal) valid() bool {
	if !serviceRX.MatchString(w.Service) || PrivateComponent(w.Service) || !withdrawalMethod.MatchString(w.Method) || !strings.HasPrefix(w.Path, "/") || !printable(w.Path, 512, false) || !printable(w.Argument, 256, true) || !printable(w.Protocol, 32, true) || len(w.Rules) < 1 || len(w.Rules) > 64 {
		return false
	}
	for i, id := range w.Rules {
		if id < 1 || id > 999999 || (i > 0 && id <= w.Rules[i-1]) {
			return false
		}
	}
	return reviewedReason(w.Reason)
}

// reviewedReason: one sentence of 10–350 bytes ending with a full stop, as the
// community service requires for every reviewer-written reason.
func reviewedReason(s string) bool {
	return len(s) >= 10 && len(s) <= 350 && utf8.ValidString(s) && !strings.ContainsAny(s, "\r\n!?") && strings.HasSuffix(s, ".") && !strings.Contains(s[:len(s)-1], ". ") && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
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
	// PublishersVersion and PublishersDigest: the newest publisher list seen.
	// Older lists, and another list under the same version, are refused, so
	// a removed publisher stays removed (absent in state files written before
	// publisher lists existed).
	PublishersVersion int64  `json:"publishers_version,omitempty"`
	PublishersDigest  string `json:"publishers_digest,omitempty"`
}
type CatalogueVerifier struct {
	mu      sync.Mutex
	store   *diskStore
	state   catalogueState
	keys    map[string]ed25519.PublicKey
	minList int64
	now     func() time.Time
	closed  bool
}

// Keys are the maintainer's root keys: out-of-band trust anchors. They sign
// only the publisher list in each catalogue; a catalogue can never install a
// root key. Publisher lists below minList are refused.
func OpenCatalogueVerifier(path string, keys map[string]ed25519.PublicKey, minList int64) (*CatalogueVerifier, error) {
	if len(keys) < 1 || len(keys) > 2 || minList < 1 {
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
	v := &CatalogueVerifier{store: store, keys: clone, minList: minList, now: time.Now, state: catalogueState{Schema: "waf-profile-catalogue-state/v1", Pins: map[string]profilePin{}}}
	b, err := store.read(32768)
	if err == nil && b != nil {
		v.state = catalogueState{}
		err = strictJSON(b, &v.state, 32768)
		if err == nil && (v.state.Schema != "waf-profile-catalogue-state/v1" || v.state.Version < 1 || len(v.state.Digest) != 64 || len(v.state.Pins) > 64 || v.state.Pins == nil || v.state.PublishersVersion < 0 || (v.state.PublishersVersion == 0) != (v.state.PublishersDigest == "") || (v.state.PublishersDigest != "" && len(v.state.PublishersDigest) != 64)) {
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

// verified is a catalogue that passed verify: its digest, the digest of its
// publisher list, and whether that list is newer than the remembered one.
type verified struct {
	Catalogue
	digest, list string
	newList      bool
}

// verify checks bytes under v.mu: the root key signed the publisher list they
// carry, a key on that list signed the bytes, the payload rules hold, and
// neither the list nor the catalogue goes back behind what was seen.
//
// The root-signed list orders catalogues first: a catalogue with a newer list
// replaces the remembered one whatever its catalogue and entry versions. So a
// publisher key that leaked and signed the highest version cannot outlast its
// removal from the list. State from before publisher lists (list version 0)
// keeps its catalogue and entry versions at list version 1; a later list
// resets them as usual.
func (v *CatalogueVerifier) verify(payload []byte, keyID string, signature []byte) (verified, error) {
	if v.closed || len(payload) > MaxCatalogueBytes || len(signature) != ed25519.SignatureSize {
		return verified{}, ErrCatalogue
	}
	// The list names the signing key, so it is read before the signature
	// check; the strict parse below must find the same list.
	var head struct {
		Publishers PublisherEnvelope `json:"publishers"`
	}
	if json.Unmarshal(payload, &head) != nil {
		return verified{}, ErrCatalogue
	}
	keys, err := head.Publishers.Verify(v.keys)
	if err != nil {
		return verified{}, ErrCatalogue
	}
	key := keys[keyID]
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte(CatalogueSchema+"\n"), payload...), signature) {
		return verified{}, ErrCatalogue
	}
	c, err := ValidateCataloguePayload(payload, v.now())
	if err != nil {
		return verified{}, err
	}
	seen, err1 := canonical(head.Publishers)
	strict, err2 := canonical(c.Publishers)
	if err1 != nil || err2 != nil || string(seen) != string(strict) {
		return verified{}, ErrCatalogue
	}
	lb, err := canonical(c.Publishers.List)
	if err != nil {
		return verified{}, ErrCatalogue
	}
	out := verified{Catalogue: c, digest: digest(CatalogueSchema+"\n", payload), list: digest(PublishersSchema+"\n", lb)}
	switch lv, seen := c.Publishers.List.Version, v.state.PublishersVersion; {
	case lv < v.minList, lv < seen, lv == seen && out.list != v.state.PublishersDigest:
		return verified{}, ErrRollback
	case lv > seen && (seen > 0 || lv > 1):
		out.newList = true
	case v.behind(c.Version, out.digest):
		return verified{}, ErrRollback
	}
	return out, nil
}

// Signed checks the signatures, the payload rules, the catalogue and
// publisher list versions and the entry pins without remembering anything:
// whether bytes are worth the attack test before VerifyAndRemember accepts
// them. An older or equivocating catalogue or entry never costs a test run.
func (v *CatalogueVerifier) Signed(payload []byte, keyID string, signature []byte) (Catalogue, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, err := v.verify(payload, keyID, signature)
	if err != nil {
		return Catalogue{}, false
	}
	if _, err := v.nextPins(c); err != nil {
		return Catalogue{}, false
	}
	return c.Catalogue, true
}

// nextPins returns the entry pins after c without remembering them: an entry
// may not go back below or change at the version it was seen at. A newer
// publisher list starts the pins afresh from its catalogue.
func (v *CatalogueVerifier) nextPins(c verified) (map[string]profilePin, error) {
	pins := map[string]profilePin{}
	if !c.newList {
		for id, p := range v.state.Pins {
			pins[id] = p
		}
	}
	for _, p := range c.Profiles {
		b, err := canonical(p)
		if err != nil {
			return nil, ErrCatalogue
		}
		hash := digest("waf-profile/v1\n", b)
		old, exists := pins[p.ID]
		if exists && (p.Version < old.Version || (p.Version == old.Version && hash != old.Digest)) {
			return nil, ErrRollback
		}
		pins[p.ID] = profilePin{Version: p.Version, Digest: hash}
	}
	if len(pins) > 64 {
		return nil, ErrCatalogue
	}
	return pins, nil
}

// behind: a catalogue with this version and digest goes back behind the
// remembered one (older, or the same version with other bytes).
func (v *CatalogueVerifier) behind(version int64, dh string) bool {
	return version < v.state.Version || (version == v.state.Version && dh != v.state.Digest)
}

// VerifyAndRemember returns DATA for an update notice, not host configuration.
// The high-water marks are persisted before returning any accepted catalogue.
// Identical re-downloads are allowed; same-version different bytes are not.
func (v *CatalogueVerifier) VerifyAndRemember(payload []byte, keyID string, signature []byte) (Catalogue, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, err := v.verify(payload, keyID, signature)
	if err != nil {
		return Catalogue{}, err
	}
	pins, err := v.nextPins(c)
	if err != nil {
		return Catalogue{}, err
	}
	if c.newList || c.Version > v.state.Version || c.Publishers.List.Version > v.state.PublishersVersion {
		state := catalogueState{Schema: v.state.Schema, Version: c.Version, Digest: c.digest, Pins: pins, PublishersVersion: c.Publishers.List.Version, PublishersDigest: c.list}
		if err := v.store.write(state, 32768); err != nil {
			return Catalogue{}, err
		}
		v.state = state
	}
	return c.Catalogue, nil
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
	o, _, ok := offer(p)
	return o, ok
}

// CatalogueOffer is OfferedProfile plus the community lines of the offer, for the
// maintainer tool's attack test and field totals.
func CatalogueOffer(p profiles.Profile) (profiles.Profile, []profiles.Exception, bool) {
	return offer(p)
}

// CatalogueLines is the offer an entry makes to any plugin build, also one whose
// bundled version is at or above the entry (older builds offer it): this
// build's bundled lines plus the entry's lines. The maintainer tool tests every
// entry this way before signing.
func CatalogueLines(p profiles.Profile) (profiles.Profile, []profiles.Exception, bool) {
	if o, added, ok := offer(p); ok {
		return o, added, true
	}
	bundled, _ := profiles.Get(p.ID)
	out := bundled
	out.Exceptions = slices.Clone(bundled.Exceptions)
	added := []profiles.Exception{}
	for _, e := range p.Exceptions {
		if rest := uncovered(bundled, e); len(rest.Rules) > 0 {
			out.Exceptions = append(out.Exceptions, rest)
			added = append(added, rest)
		}
	}
	return out, added, out.Validate() == nil
}

// offer also returns the community lines of the offer: the lines the plugin
// does not ship itself, which the attack test checks before anything is offered.
func offer(p profiles.Profile) (profiles.Profile, []profiles.Exception, bool) {
	bundled, ok := profiles.Get(p.ID)
	if !ok {
		// An entry whose lines were all withdrawn offers nothing; the
		// withdrawal tasks remove the lines where they were applied.
		return p, slices.Clone(p.Exceptions), len(p.Exceptions) > 0
	}
	if p.Version <= bundled.Version {
		return profiles.Profile{}, nil, false
	}
	out := bundled
	out.Version = p.Version
	out.Exceptions = slices.Clone(bundled.Exceptions)
	added := []profiles.Exception{}
	for _, e := range p.Exceptions {
		if rest := uncovered(bundled, e); len(rest.Rules) > 0 {
			out.Exceptions = append(out.Exceptions, rest)
			added = append(added, rest)
		}
	}
	// Offer only what Apply accepts: the merged profile carries the bundled name,
	// which the stored reasons include.
	if out.Validate() != nil {
		return profiles.Profile{}, nil, false
	}
	return out, added, true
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
