// Package community is an opt-in, off-request-path client. It never applies policy.
package community

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	contract "zoraxy-waf-plugin/community"
	"zoraxy-waf-plugin/internal/fieldscope"
	"zoraxy-waf-plugin/internal/profiles"
)

const ProposalSchema = "waf-profile-proposal/v2"
const MaxProposalBytes = 2048

var ErrProposal = errors.New("This exception is not safe to publish; it must stay local.")
var ErrPrivateField = fieldscope.ErrField
var ErrService = errors.New("Use a public service ID, not a domain, address or token.")
var ErrQuery = errors.New("Remove the query string or fragment before sharing this path.")

type Proposal struct {
	Protocol       string `json:"protocol,omitempty"`
	MediaType      string `json:"media_type,omitempty"`
	Schema         string `json:"schema"`
	Service        string `json:"service"`
	ProfileVersion int    `json:"profile_version"`
	Kind           string `json:"kind"`
	Rules          []int  `json:"rules"`
	TargetClass    string `json:"target_class"`
	Argument       string `json:"argument"`
	Method         string `json:"method"`
	Path           string `json:"path"`
}
type privacyPolicy struct {
	ShortHexPattern    string           `json:"short_hex_pattern"`
	TokenMinLength     int              `json:"token_min_length"`
	TokenPattern       string           `json:"token_pattern"`
	Classes            map[string][]int `json:"classes"`
	MaxSegment         int              `json:"max_segment"`
	EntropyMinLength   int              `json:"entropy_min_length"`
	EntropyMinDistinct int              `json:"entropy_min_distinct"`
	Patterns           []string         `json:"patterns"`
}

var policy = func() privacyPolicy {
	var p privacyPolicy
	if json.Unmarshal([]byte(contract.Policy), &p) != nil || p.MaxSegment < 1 || len(p.Classes) == 0 {
		panic("invalid embedded privacy denylist")
	}
	return p
}()
var serviceRX = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,39}$`)

// PrivateComponent is deterministic in Go and JS. Entropy means at least 12
// distinct ASCII characters in at least 20 bytes (a conservative diversity
// threshold, not a probabilistic secret detector). Readable names remain an
// explicitly disclosed residual risk and can be hidden manually in the preview.
func PrivateComponent(s string) bool { return fieldscope.PrivateComponent(s) }

// SanitizePath removes private components before callers choose a protocol scope.
// It is not a runtime validator; the complete proposal must still pass Sanitize.
func SanitizePath(path string) (string, error) {
	if strings.ContainsAny(path, "?#") {
		return "", ErrQuery
	}
	if len(path) > 8192 {
		return "", ErrProposal
	}
	segments := strings.Split(path, "/")
	for i, s := range segments {
		if s != "*" && PrivateComponent(s) {
			segments[i] = "*"
		}
	}
	return strings.Join(segments, "/"), nil
}

// Sanitize constructs only schema fields, before any preview or queue write.
// A receiver accepts only already-sanitized canonical bytes, never repairs wire.
func Sanitize(p Proposal) (Proposal, error) {
	if !serviceRX.MatchString(p.Service) || PrivateComponent(p.Service) {
		return Proposal{}, ErrService
	}
	path, err := SanitizePath(p.Path)
	if err != nil {
		return Proposal{}, err
	}
	p.Path = path
	p.Argument, err = fieldscope.Normalize(p.Argument)
	if err != nil {
		return Proposal{}, err
	}
	if err := p.validateSafe(); err != nil {
		return Proposal{}, err
	}
	return p, nil
}
func (p Proposal) Validate() error {
	q, err := Sanitize(p)
	if err != nil {
		return err
	}
	if p.Path != q.Path || p.Argument != q.Argument {
		return ErrProposal
	}
	return nil
}
func (p Proposal) validateSafe() error {
	if p.Schema != ProposalSchema || p.Kind != "exception" || p.ProfileVersion < 0 || p.ProfileVersion >= 1000000 || len(p.Rules) < 1 || len(p.Rules) > 16 {
		return ErrProposal
	}
	literal := false
	for _, s := range strings.Split(p.Path, "/") {
		if strings.Contains(s, "*") && s != "*" {
			return ErrProposal
		}
		literal = literal || (s != "" && s != "*")
	}
	if !literal {
		return ErrProposal
	}
	for i, id := range p.Rules {
		if !slices.Contains(policy.Classes[p.TargetClass], id) || (i > 0 && id <= p.Rules[i-1]) {
			return ErrProposal
		}
	}
	if p.runtimeProfile().Validate() != nil {
		return ErrProposal
	}
	return nil
}
func (p Proposal) exception() profiles.Exception {
	return profiles.Exception{Protocol: p.Protocol, MediaType: p.MediaType, Rules: append([]int{}, p.Rules...), Method: p.Method, Path: p.Path, Argument: p.Argument, TargetClass: p.TargetClass, Reason: "This narrowly scoped exception requires explicit administrator review."}
}
func (p Proposal) runtimeProfile() profiles.Profile {
	// These local validation placeholders are NEVER sent. The reviewer supplies
	// the real name/homepage when preparing a new catalogue profile.
	name, homepage := p.Service, "https://example.invalid"
	if bundled, ok := profiles.Get(p.Service); ok {
		name, homepage = bundled.Name, bundled.Homepage
	}
	return profiles.Profile{SchemaVersion: 1, ID: p.Service, Name: name, Version: p.ProfileVersion + 1, Homepage: homepage, Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: []profiles.Exception{p.exception()}}
}
func Preview(p Proposal) ([]byte, string, error) {
	p, err := Sanitize(p)
	if err != nil {
		return nil, "", err
	}
	b, err := canonical(p)
	if err != nil || len(b) > MaxProposalBytes {
		return nil, "", ErrProposal
	}
	return b, digest(ProposalSchema+"\n", b), nil
}
func ParseProposal(b []byte) (Proposal, error) {
	var p Proposal
	if strictJSON(b, &p, MaxProposalBytes) != nil {
		return p, ErrProposal
	}
	wire, _, err := Preview(p)
	if err != nil || !bytes.Equal(b, wire) {
		return Proposal{}, ErrProposal
	}
	return p, nil
}
func digest(domain string, b []byte) string {
	h := sha256.Sum256(append([]byte(domain), b...))
	return hex.EncodeToString(h[:])
}
func canonical(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var a any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err = d.Decode(&a); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	err = e.Encode(a)
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), err
}
