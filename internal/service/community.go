package service

import (
	"context"
	"errors"
	"golang.org/x/net/publicsuffix"
	"net"
	"strings"

	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/profiles"
)

func (s *Service) Community() *community.Client {
	s.community.BindShield(s.runShield)
	_ = s.runShield(context.Background(), false)
	return s.community
}

type SharePreview struct {
	BrokerURL   string `json:"broker_url"`
	Revision    uint64 `json:"revision"`
	ExceptionID string `json:"exception_id"`
	Service     string `json:"service"`
	Body        string `json:"body"`
	Fingerprint string `json:"fingerprint"`
}

// The only proposal source is a saved exception explicitly selected by its ID.
// No inspector, finding, request, local reason or host record enters the wire.
type ShareOptions struct {
	ownHosts  []string // local only: never accepted from or emitted to JSON
	Hide      []int    `json:"hide,omitempty"`
	MediaType string   `json:"-"` // ignored legacy caller input; never stored or sent
}

// Snapshot known route names without making a network request on the share path.
func (s *Service) shareOptions(options []ShareOptions) ShareOptions {
	var opt ShareOptions
	if len(options) > 0 {
		opt = options[0]
	}
	opt.ownHosts = nil
	routes, _ := s.routeSnapshot(0)
	for _, r := range routes {
		opt.ownHosts = append(opt.ownHosts, r.Host)
		opt.ownHosts = append(opt.ownHosts, r.Aliases...)
	}
	return opt
}

// Local denylist uses known names, not a guess that every dotted field is a host.
func ownHostNames(c config.Config, routes []string) []string {
	set := map[string]bool{}
	add := func(raw string) {
		host := strings.TrimPrefix(config.CanonicalHost(raw), "*.")
		if host == "" {
			return
		}
		set[host] = true
		if net.ParseIP(host) == nil {
			if domain, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
				set[domain] = true
			}
		}
	}
	for host := range c.Hosts {
		add(host)
	}
	for _, ex := range c.Exceptions {
		add(ex.Host)
	}
	for _, host := range routes {
		add(host)
	}
	out := make([]string, 0, len(set))
	for host := range set {
		out = append(out, host)
	}
	return out
}
func containsOwnHost(value string, hosts []string) bool {
	value = strings.ToLower(value)
	for _, host := range hosts {
		if strings.Contains(value, host) {
			return true
		}
	}
	return false
}

func savedProposal(c config.Config, exceptionID, serviceID string, options ...ShareOptions) (community.Proposal, error) {
	var opt ShareOptions
	if len(options) > 0 {
		opt = options[0]
	}
	if len(opt.Hide) > 256 {
		return community.Proposal{}, community.ErrProposal
	}
	for _, ex := range c.Exceptions {
		if ex.ID != exceptionID {
			continue
		}
		if ex.AllRules {
			return community.Proposal{}, errors.New("Fields without inspection cannot be shared.")
		}
		if serviceID == "" && len(c.Hosts[ex.Host].Profiles) == 1 {
			serviceID = c.Hosts[ex.Host].Profiles[0].ID
		}
		if serviceID == "" {
			return community.Proposal{}, errors.New("Enter the public service ID once to share its rules.")
		}
		version := 0
		if p, ok := profiles.Get(serviceID); ok {
			version = p.Version
		}
		for _, ap := range c.Hosts[ex.Host].Profiles {
			if ap.ID == serviceID {
				version = ap.Version
			}
		}
		class := ""
		for name, family := range profiles.ClassFamilies {
			if ex.RuleID >= family[0] && ex.RuleID <= family[1] {
				class = name
			}
		}
		q := community.Proposal{Schema: community.ProposalSchema, Service: serviceID, ProfileVersion: version, Kind: "exception", Rules: []int{ex.RuleID}, TargetClass: class, Argument: ex.Argument, Method: ex.Method, Path: ex.Path, Protocol: ex.Protocol, MediaType: ex.MediaType}
		own := ownHostNames(c, opt.ownHosts)
		if containsOwnHost(q.Argument, own) {
			return community.Proposal{}, community.ErrPrivateField
		}
		// Bound raw input before hiding; sanitizing must not evade the byte limit.
		path, err := community.SanitizePath(q.Path)
		if err != nil {
			return community.Proposal{}, err
		}
		parts := strings.Split(path, "/")
		for i, part := range parts {
			if containsOwnHost(part, own) {
				parts[i] = "*"
			}
		}
		for _, i := range opt.Hide {
			if i <= 0 || i >= len(parts) || parts[i] == "" {
				return community.Proposal{}, community.ErrProposal
			}
			parts[i] = "*"
		}
		q.Path = strings.Join(parts, "/")
		if q.Argument == "" && q.Protocol == "" {
			if ex.RuleID == 920180 {
				q.Protocol = "empty-body"
			}
			if ex.RuleID == 920420 {
				q.Protocol = "body-form"
			}
		}
		return community.Sanitize(q)
	}
	return community.Proposal{}, errors.New("Saved exception no longer exists; choose it again.")
}
func (s *Service) PreviewShare(exceptionID, serviceID string, options ...ShareOptions) (SharePreview, error) {
	c := s.Current()
	q, err := savedProposal(c, exceptionID, serviceID, s.shareOptions(options))
	if err != nil {
		return SharePreview{}, err
	}
	body, fp, err := community.Preview(q)
	return SharePreview{BrokerURL: s.community.Status().BrokerURL, Revision: c.Revision, ExceptionID: exceptionID, Service: q.Service, Body: string(body), Fingerprint: fp}, err
}

// errSuperseded: the plugin already ships this catalogue entry's additions.
var errSuperseded = errors.New("This community update is already part of the plugin.")

// offered turns a verified catalogue entry into what this build applies: for a
// bundled app the bundled profile plus the reviewed additions (OfferedProfile).
func offered(fn func(profiles.Profile) error) func(profiles.Profile) error {
	return func(p profiles.Profile) error {
		o, ok := community.OfferedProfile(p)
		if !ok {
			return errSuperseded
		}
		return fn(o)
	}
}
func (s *Service) PreviewCommunityProfile(host, id, token string) (ProfilePreview, error) {
	var out ProfilePreview
	err := s.community.WithProfile(id, token, func(p profiles.Profile) error {
		o, added, ok := community.CatalogueOffer(p)
		if !ok {
			return errSuperseded
		}
		var err error
		if out, err = s.previewProfileData(host, o); err != nil {
			return err
		}
		out.Source, out.CatalogueToken = "community", token
		// The whole community share of the offer, not only what is new on this
		// host: several small updates add up, and the admin sees the sum.
		out.Community = added
		if bundled, ok := profiles.Get(id); ok {
			out.ShippedVersion = bundled.Version
		}
		return nil
	})
	return out, err
}

// confirmMethods: a bundled app's offer brings the plugin's methods (e.g. PUT,
// PATCH, DELETE), which the admin confirms exactly like for the bundled profile.
func (s *Service) ApplyCommunityProfile(host, id, token string, confirmMethods bool, revision uint64) (config.Config, error) {
	return s.applyProfileResolved(host, confirmMethods, revision, func(fn func(profiles.Profile) error) error {
		return s.community.WithProfile(id, token, offered(fn))
	})
}
