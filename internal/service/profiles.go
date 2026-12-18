package service

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/crsplugins"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/profiles"
)

var ErrProfileConflict = errors.New("configuration changed; review the profile again")
var errProfileUnchanged = errors.New("profile already applied")

type ProfileSuggestion struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Version  int    `json:"version"`
	Evidence string `json:"evidence"`
}
type ProfileState struct {
	config.AppliedProfile
	Name            string `json:"name"`
	Modified        bool   `json:"modified"`
	UpdateAvailable bool   `json:"update_available"`
	Inactive        bool   `json:"inactive,omitempty"`
	// A community update: the verified catalogue offers a newer version; the
	// review and Apply use this catalogue (token), never an unreviewed one.
	UpdateSource  string `json:"update_source,omitempty"`
	UpdateVersion int    `json:"update_version,omitempty"`
	UpdateToken   string `json:"update_token,omitempty"`
}
type ProfilePreview struct {
	Source         string             `json:"source,omitempty"`
	CatalogueToken string             `json:"catalogue_token,omitempty"`
	Revision       uint64             `json:"revision"`
	Host           string             `json:"host"`
	Profile        profiles.Profile   `json:"profile"`
	MethodsBefore  []string           `json:"methods_before"`
	MethodsAfter   []string           `json:"methods_after"`
	Added          []config.Exception `json:"added"`
	Removed        []config.Exception `json:"removed"`
	// The same change by effect, for the review: lines new to the host (or
	// applying again), lines the version no longer has, lines that stay.
	New          []config.Exception `json:"new"`
	Kept         []config.Exception `json:"kept"`
	Dropped      []config.Exception `json:"dropped"`
	Unchanged    bool               `json:"unchanged"`
	PluginBefore string             `json:"plugin_before,omitempty"`
	PluginAfter  string             `json:"plugin_after,omitempty"`
	// Open findings of the host, and how many of them applying resolves.
	Open   int `json:"open"`
	Covers int `json:"covers"`
	// A catalogue offer: every community line it holds on top of the version
	// the plugin ships (ShippedVersion 0: the plugin ships no profile for it).
	Community      []profiles.Exception `json:"community,omitempty"`
	ShippedVersion int                  `json:"shipped_version,omitempty"`
	// Blocked: why Apply is refused on this host (lines of two app profiles
	// would meet, one of them from the community).
	Blocked string `json:"blocked,omitempty"`
}

func profileSource(id string, version int) string { return fmt.Sprintf("profile:%s@%d", id, version) }

// ownsException: a profile owns exactly the exceptions with its source on its
// own host. An exception an admin moved to another host belongs to that host
// from then on and is never removed with the profile of the first one.
func ownsException(host, id string, ex config.Exception) bool {
	return sourceIs(ex.Source, id) && ex.Host == host
}
func sourceIs(source, id string) bool { return strings.HasPrefix(source, "profile:"+id+"@") }
func profileExceptions(host string, p profiles.Profile, now time.Time) []config.Exception {
	out := []config.Exception{}
	for _, ex := range p.Exceptions {
		syntax := 0
		if strings.Contains(strings.TrimSuffix(ex.Path, "*"), "*") {
			syntax = 2
		}
		ids, all := ex.Rules, ex.TargetClass == profiles.ClassSecret
		if all {
			ids = []int{0} // a secret field is removed from every rule
		}
		for _, id := range ids {
			out = append(out, config.Exception{PathSyntax: syntax, Protocol: ex.Protocol, MediaType: ex.MediaType, RuleID: id, AllRules: all, Host: host, Method: ex.Method, Path: ex.Path, Argument: ex.Argument, Reason: profiles.StoredReason(p, ex), Source: profileSource(p.ID, p.Version), CreatedAt: now.UTC(), ExpiresAt: now.UTC().Add(config.DefaultExceptionLife)})
		}
	}
	return out
}
func sameException(a, b config.Exception) bool {
	return sameScope(a, b) && a.Source == b.Source && a.Reason == b.Reason
}

// sameScope: the same rule switched off for the same requests and field.
func sameScope(a, b config.Exception) bool {
	return a.RuleID == b.RuleID && a.AllRules == b.AllRules && a.Host == b.Host && a.Method == b.Method && a.Path == b.Path && a.Argument == b.Argument && a.Protocol == b.Protocol && a.MediaType == b.MediaType
}
func profilePreview(c config.Config, host string, p profiles.Profile, now time.Time) ProfilePreview {
	before := append([]string{}, c.Hosts[host].Methods...)
	after := append([]string{}, before...)
	extra, _ := p.ExtraMethods()
	for _, m := range extra {
		if !slices.Contains(after, m) {
			after = append(after, m)
		}
	}
	out := ProfilePreview{Revision: c.Revision, Host: host, Profile: p, MethodsBefore: before, MethodsAfter: after, Added: []config.Exception{}, Removed: []config.Exception{}, New: []config.Exception{}, Kept: []config.Exception{}, Dropped: []config.Exception{}}
	out.PluginAfter = crsplugins.Commit(p.CRSPlugin)
	for _, ap := range c.Hosts[host].Profiles {
		if ap.ID == p.ID {
			out.PluginBefore = ap.PluginCommit
		}
		// A modified or expired profile is not "unchanged": applying it again
		// restores exactly the catalogue scopes and a fresh expiry.
		if ap.ID == p.ID && ap.Version == p.Version && ap.PluginCommit == out.PluginAfter && !profileModified(c, host, ap, p, now) {
			out.Unchanged = true
			return out
		}
	}
	expected := profileExceptions(host, p, now)
	for _, ex := range c.Exceptions {
		if ownsException(host, p.ID, ex) {
			out.Removed = append(out.Removed, ex)
		}
	}
	// An update is a replacement of exactly this profile's owned scopes. Show
	// full old and new entries so even changes to a reason/field are reviewable.
	out.Added = expected
	// A line the host already has and that still applies keeps its expiry
	// and its creation date through a re-apply or an update: the date the
	// admin set, "never", or a past date that is still marked for review.
	// Only new lines and lines that stopped applying get one year.
	for i := range out.Added {
		a := &out.Added[i]
		for _, old := range out.Removed {
			if sameScope(*a, old) && c.InForce(old, now) {
				a.CreatedAt, a.NoExpiry, a.ExpiresAt = old.CreatedAt, old.NoExpiry, old.ExpiresAt
				break
			}
		}
	}
	// What the update changes in effect. A line counts as kept only while its
	// old line still applies with the same protocol variant; everything else is new.
	sameEffect := sameScope
	for _, a := range out.Added {
		if slices.ContainsFunc(out.Removed, func(old config.Exception) bool { return sameEffect(a, old) && c.InForce(old, now) }) {
			out.Kept = append(out.Kept, a)
		} else {
			out.New = append(out.New, a)
		}
	}
	for _, old := range out.Removed {
		if !slices.ContainsFunc(out.Added, func(a config.Exception) bool { return sameEffect(a, old) }) {
			out.Dropped = append(out.Dropped, old)
		}
	}
	return out
}
func (s *Service) PreviewProfile(host, id string) (ProfilePreview, error) {
	p, ok := profiles.Get(id)
	if !ok {
		return ProfilePreview{}, errors.New("unknown profile")
	}
	return s.previewProfileData(host, p)
}
func (s *Service) previewProfileData(host string, p profiles.Profile) (ProfilePreview, error) {
	if !config.ValidKey(host) || host == "/" || strings.ContainsAny(host, "*") {
		return ProfilePreview{}, errors.New("choose an exact host")
	}
	c := s.Current()
	if p.CRSPlugin != "" && c.Engine != config.EngineCoraza || !s.Capabilities().RuleExclusions {
		return ProfilePreview{}, engine.ErrUnsupported
	}
	now := s.opts.Now()
	s.seedAlias(&c, host)
	pr := profilePreview(c, host, p, now)
	if !pr.Unchanged {
		sim := c.Clone()
		applyProfileTo(&sim, host, p, pr)
		if err := profileOverlap(c, config.WithPathSyntax(sim)); err != nil {
			pr.Blocked = err.Error()
		}
	}
	// What applying does to the host's open findings, counted the same way
	// as afterwards: the configuration as it would be saved.
	routes, info := s.routeSnapshot(0)
	rec := s.learn.Snapshot()
	open := map[string]bool{}
	for _, h := range hostStatuses(c, routes, info, rec, now) {
		if h.Host == host {
			for _, f := range h.Findings {
				if f.Status == "open" {
					open[f.Key] = true
				}
			}
		}
	}
	pr.Open = len(open)
	if len(open) > 0 && !pr.Unchanged {
		sim := c.Clone()
		applyProfileTo(&sim, host, p, pr)
		for _, h := range hostStatuses(sim, routes, info, rec, now) {
			if h.Host == host {
				for _, f := range h.Findings {
					if open[f.Key] && f.Status == "resolved" {
						pr.Covers++
					}
				}
			}
		}
	}
	return pr, nil
}

// applyProfileTo changes c the way applying the previewed profile does.
func applyProfileTo(c *config.Config, host string, p profiles.Profile, pr ProfilePreview) {
	h := c.Hosts[host]
	if h.Mode == "" {
		h.Mode = config.ModeInherit
	}
	h.Methods = pr.MethodsAfter
	h.Profiles = slices.DeleteFunc(slices.Clone(h.Profiles), func(ap config.AppliedProfile) bool { return ap.ID == p.ID })
	added := slices.Clone(pr.Added)
	owned := []string{}
	for i := range added {
		added[i].ID = events.NewID()
		owned = append(owned, added[i].ID)
	}
	h.Profiles = append(h.Profiles, config.AppliedProfile{ID: p.ID, Version: p.Version, ExceptionIDs: owned, PluginCommit: pr.PluginAfter})
	h.DismissedProfiles = slices.DeleteFunc(slices.Clone(h.DismissedProfiles), func(x string) bool { return x == p.ID })
	if c.Hosts == nil {
		c.Hosts = map[string]config.HostOverride{}
	}
	c.Hosts[host] = h
	c.Exceptions = slices.DeleteFunc(slices.Clone(c.Exceptions), func(ex config.Exception) bool {
		return slices.ContainsFunc(pr.Removed, func(old config.Exception) bool { return old.ID == ex.ID })
	})
	c.Exceptions = append(c.Exceptions, added...)
}
func (s *Service) ApplyProfile(host, id string, confirmMethods bool, revision uint64) (config.Config, error) {
	return s.applyProfileResolved(host, confirmMethods, revision, func(fn func(profiles.Profile) error) error {
		p, ok := profiles.Get(id)
		if !ok {
			return errors.New("unknown profile")
		}
		return fn(p)
	})
}

// Both bundled and verified inbound data use this one revision-checked apply
// engine. The resolver remains pinned until validation and mutation complete.
func (s *Service) applyProfileResolved(host string, confirmMethods bool, revision uint64, resolve func(func(profiles.Profile) error) error) (config.Config, error) {
	if !config.ValidKey(host) || host == "/" || strings.ContainsAny(host, "*") {
		return config.Config{}, errors.New("choose an exact host")
	}
	var unchanged config.Config
	saved, err := s.ApplyNote("Applied reviewed service profile to "+host, func(c *config.Config) error {
		if c.Revision != revision {
			return ErrProfileConflict
		}
		return resolve(func(p profiles.Profile) error {
			if p.Validate() != nil {
				return errors.New("invalid profile")
			}
			if p.CRSPlugin != "" && c.Engine != config.EngineCoraza || !s.Capabilities().RuleExclusions {
				return engine.ErrUnsupported
			}
			for _, ap := range c.Hosts[host].Profiles {
				if ap.ID == p.ID && ap.Version > p.Version {
					return errors.New("profile downgrade refused")
				}
			}
			s.seedAlias(c, host)
			pr := profilePreview(*c, host, p, s.opts.Now())
			if pr.Unchanged {
				unchanged = c.Clone()
				return errProfileUnchanged
			}
			if len(pr.MethodsAfter) > len(pr.MethodsBefore) && !confirmMethods {
				return errors.New("confirm the additional methods")
			}
			applyProfileTo(c, host, p, pr)
			return nil
		})
	})
	if errors.Is(err, errProfileUnchanged) {
		return unchanged, nil
	}
	return saved, err
}
func (s *Service) RemoveProfile(host, id string, revision uint64) (config.Config, error) {
	if !config.ValidKey(host) || id == "" {
		return config.Config{}, errors.New("unknown host/profile")
	}
	// A profile retired from the catalogue can still be removed with its
	// exceptions; the applied list decides, not the catalogue.
	name := id
	if p, ok := profiles.Get(id); ok {
		name = p.Name
	}
	return s.ApplyNote(fmt.Sprintf("Removed service profile %s from %s (methods kept)", name, host), func(c *config.Config) error {
		if c.Revision != revision {
			return ErrProfileConflict
		}
		h := c.Hosts[host]
		if !slices.ContainsFunc(h.Profiles, func(ap config.AppliedProfile) bool { return ap.ID == id }) {
			return errors.New("profile is not applied")
		}
		c.Exceptions = slices.DeleteFunc(c.Exceptions, func(ex config.Exception) bool { return ownsException(host, id, ex) })
		h.Profiles = slices.DeleteFunc(h.Profiles, func(ap config.AppliedProfile) bool { return ap.ID == id })
		c.Hosts[host] = h
		return nil
	})
}
func (s *Service) DismissProfile(host, id string, revision uint64) (config.Config, error) {
	p, ok := profiles.Get(id)
	if !ok || !config.ValidKey(host) {
		return config.Config{}, errors.New("unknown host/profile")
	}
	return s.ApplyNote(fmt.Sprintf("Dismissed service profile %s for %s", p.Name, host), func(c *config.Config) error {
		if c.Revision != revision {
			return ErrProfileConflict
		}
		s.seedAlias(c, host)
		h := c.Hosts[host]
		if h.Mode == "" {
			h.Mode = config.ModeInherit
		}
		if !slices.Contains(h.DismissedProfiles, id) {
			h.DismissedProfiles = append(h.DismissedProfiles, id)
		}
		c.Hosts[host] = h
		return nil
	})
}
func decorateProfiles(r *HostStatus, c config.Config, hr learning.Host, now time.Time) {
	r.SuggestedProfiles = []ProfileSuggestion{}
	r.AppliedProfiles = []ProfileState{}
	h := c.Hosts[r.Host]
	r.DismissedProfiles = append([]string{}, h.DismissedProfiles...)
	for _, ap := range h.Profiles {
		p, ok := profiles.Get(ap.ID)
		ps := ProfileState{AppliedProfile: ap, Name: ap.ID, Modified: !ok}
		if ok {
			ps.Name = p.Name
			ps.Inactive = p.CRSPlugin != "" && (c.Engine != config.EngineCoraza || ap.PluginCommit != crsplugins.Commit(p.CRSPlugin))
			// A community version above the bundled one is updated from the catalogue only.
			ps.UpdateAvailable = p.Version > ap.Version || p.Version == ap.Version && p.CRSPlugin != "" && ap.PluginCommit != crsplugins.Commit(p.CRSPlugin)
			// Only compare a catalogue at the same version. Old versions are retained
			// until the admin reviews the replacement, never silently re-materialised.
			if ap.Version == p.Version {
				ps.Modified = profileModified(c, r.Host, ap, p, now)
			}
		}
		r.AppliedProfiles = append(r.AppliedProfiles, ps)
	}
	if !r.Protected || r.Disabled || r.Wildcard {
		return
	}
	for _, p := range profiles.All() {
		if p.CRSPlugin != "" && c.Engine != config.EngineCoraza || slices.Contains(h.DismissedProfiles, p.ID) || slices.ContainsFunc(h.Profiles, func(ap config.AppliedProfile) bool { return ap.ID == p.ID }) {
			continue
		}
		paths := []string{}
		used := map[string]bool{}
		for _, hint := range p.Detect.Paths {
			for path, n := range hr.Paths {
				if n >= 3 && !used[path] && (path == hint || strings.HasPrefix(path, hint) && strings.HasSuffix(hint, "/") || strings.HasPrefix(path, hint+"/")) {
					paths = append(paths, hint)
					used[path] = true
					break
				}
			}
		}
		port := 0
		for _, v := range r.UpstreamPorts {
			if slices.Contains(p.Detect.Ports, v) {
				port = v
				break
			}
		}
		if len(paths) < 2 && (len(paths) < 1 || port == 0) {
			continue
		}
		evidence := "seen " + strings.Join(paths, ", ")
		if port != 0 {
			evidence += fmt.Sprintf(", backend port %d", port)
		}
		r.SuggestedProfiles = append(r.SuggestedProfiles, ProfileSuggestion{ID: p.ID, Name: p.Name, Version: p.Version, Evidence: evidence})
	}
}

// profileModified reports whether the host's copy of a profile differs from
// the catalogue at the same version: an owned scope edited, removed, added or
// expired, or a profile method taken away again.
func profileModified(c config.Config, host string, ap config.AppliedProfile, p profiles.Profile, now time.Time) bool {
	expected := profileExceptions(host, p, now)
	actual := []config.Exception{}
	for _, ex := range c.Exceptions {
		if ex.Host == host && ex.Source == profileSource(ap.ID, ap.Version) {
			actual = append(actual, ex)
		}
	}
	if len(expected) != len(actual) {
		return true
	}
	for _, want := range expected {
		if !slices.ContainsFunc(actual, func(ex config.Exception) bool {
			// The expiry is the admin's to change; what counts is that the
			// line still switches its rule off.
			return sameException(want, ex) && c.InForce(ex, now)
		}) {
			return true
		}
	}
	extra, _ := p.ExtraMethods()
	for _, m := range extra {
		if !slices.Contains(c.Hosts[host].Methods, m) {
			return true
		}
	}
	return false
}

// communityProfiles marks applied profiles the verified catalogue updates and
// checks a host's copy of a community version against that version.
func communityProfiles(r *HostStatus, c config.Config, offers map[string]profiles.Profile, token string, now time.Time) {
	for i := range r.AppliedProfiles {
		ps := &r.AppliedProfiles[i]
		o, ok := offers[ps.ID]
		if !ok {
			continue
		}
		switch {
		case o.Version > ps.Version:
			ps.UpdateAvailable, ps.UpdateSource, ps.UpdateVersion, ps.UpdateToken = true, "community", o.Version, token
		case o.Version == ps.Version:
			ps.Name = o.Name
			ps.Modified = profileModified(c, r.Host, ps.AppliedProfile, o, now)
			if o.CRSPlugin != "" && ps.PluginCommit != crsplugins.Commit(o.CRSPlugin) {
				// The plugin ships a new CRS package commit: the same version is reviewed again.
				ps.UpdateAvailable, ps.UpdateSource, ps.UpdateVersion, ps.UpdateToken = true, "community", o.Version, token
			}
		}
	}
}
