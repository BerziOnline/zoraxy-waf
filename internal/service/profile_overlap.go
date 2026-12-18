package service

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/crsplugins"
	"zoraxy-waf-plugin/internal/profiles"
	"zoraxy-waf-plugin/internal/profiles/attackgate"
)

// ProfilesMeetError: a change would let a community line and a line (or the
// CRS exclusion package) of another app profile apply to the same requests
// and field on one host.
//
// The attack test checks a catalogue entry only together with what its own
// app ships. Two catalogue entries (or one entry and another app) on one host
// add up untested, so they must never meet there: an attack split over two
// service IDs would pass both tests. The rule holds in whichever order
// profiles are applied, also for expired lines (they can apply again) and for
// lines an admin moves between hosts.
type ProfilesMeetError struct {
	Host, Community, CommunityLine, Other, OtherLine string
}

func (e ProfilesMeetError) Error() string {
	return fmt.Sprintf("On %s, %s (%s) would apply to the same requests and field as %s (%s). Lines from the community are tested only together with their own app, so they may not share a field with another app profile on one host. Use a separate host for one of the apps, or remove one of them first.", e.Host, e.Community, e.CommunityLine, e.Other, e.OtherLine)
}

// profileOverlap refuses a change that makes a community line meet another
// app profile. A meeting that already existed before the change (from a
// plugin version without this check) never blocks a change that keeps it as
// it is or makes it smaller, for example removing a withdrawn line; one more
// rule on either side makes it new.
func profileOverlap(before, after config.Config) error {
	now := meetings(after)
	if len(now) == 0 {
		return nil
	}
	old := meetings(before)
	var fresh []string
	for k, m := range now {
		if o, ok := old[k]; !ok || !subset(m.rulesA, o.rulesA) || !subset(m.rulesB, o.rulesB) {
			fresh = append(fresh, k)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	slices.Sort(fresh)
	return now[fresh[0]].err
}

func subset(a, b []string) bool {
	return !slices.ContainsFunc(a, func(x string) bool { return !slices.Contains(b, x) })
}

// meeting: a community scope and a scope of another app on one host, with
// what each switches off.
type meeting struct {
	err            ProfilesMeetError
	rulesA, rulesB []string
}

// scope: the lines of one app profile on one host for one method, path and
// field, with everything they switch off. A CRS exclusion package is one
// scope over the whole host.
type scope struct {
	id                  string
	community           bool
	pkg                 string
	method, path, field string
	rules               []string
}

func (s scope) key() string {
	return strings.Join([]string{s.id, fmt.Sprint(s.community), s.pkg, s.method, s.path, s.field}, "\x1f")
}

// meetings maps every meeting of a community scope with a scope of another
// app on the same host, keyed by where both scopes are (exception IDs change
// on re-apply), with the rules each switches off.
func meetings(c config.Config) map[string]meeting {
	shipped := map[string]profiles.Profile{}
	for _, p := range profiles.All() {
		shipped[p.ID] = p
	}
	type hostScope struct{ host, key string }
	scopes := map[hostScope]*scope{}
	order := map[string][]*scope{}
	community := map[string]bool{}
	add := func(host string, s scope, rule string) {
		k := hostScope{host, s.key()}
		if scopes[k] == nil {
			scopes[k] = &s
			order[host] = append(order[host], &s)
		}
		scopes[k].rules = append(scopes[k].rules, rule)
		community[host] = community[host] || s.community
	}
	for _, ex := range c.Exceptions {
		id, ok := profileOf(ex.Source)
		// A line with an interior star outside the path syntax for it never
		// applies (config.Exception.MatchesScope).
		if !ok || ex.PathSyntax != 2 && strings.Contains(strings.TrimSuffix(ex.Path, "*"), "*") {
			continue
		}
		p, bundled := shipped[id]
		add(ex.Host, scope{id: id, community: !bundled || !ships(p, ex), method: ex.Method, path: ex.Path, field: ex.Argument},
			fmt.Sprintf("%d/%t/%s/%s", ex.RuleID, ex.AllRules, ex.Protocol, ex.MediaType))
	}
	// A CRS exclusion package is switched on for the host exactly when the
	// engine loads it (see build): the applied commit is the shipped one.
	for host, h := range c.Hosts {
		for _, ap := range h.Profiles {
			if p, ok := shipped[ap.ID]; ok && p.CRSPlugin != "" && ap.PluginCommit == crsplugins.Commit(p.CRSPlugin) {
				add(host, scope{id: ap.ID, pkg: p.CRSPlugin}, ap.PluginCommit)
			}
		}
	}
	out := map[string]meeting{}
	for host, list := range order {
		if !community[host] {
			continue
		}
		for _, a := range list {
			if !a.community {
				continue
			}
			for _, b := range list {
				if b.id == a.id || !scopesMeet(*a, *b) {
					continue
				}
				out[host+"\x1e"+a.key()+"\x1e"+b.key()] = meeting{ProfilesMeetError{host, communityName(a.id, shipped), lineText(*a), otherName(*b, shipped), lineText(*b)}, a.rules, b.rules}
			}
		}
	}
	return out
}

// profileOf is the app profile that owns a line ("profile:<id>@<version>").
func profileOf(source string) (string, bool) {
	rest, ok := strings.CutPrefix(source, "profile:")
	if !ok {
		return "", false
	}
	id, _, ok := strings.Cut(rest, "@")
	return id, ok && id != ""
}

// ships: this plugin build ships the line in the app's profile. Anything else
// counts as from the community (a catalogue line, or a line of an older
// version or changed by hand, which nobody tested with other apps either).
func ships(p profiles.Profile, ex config.Exception) bool {
	return slices.ContainsFunc(p.Exceptions, func(b profiles.Exception) bool {
		return b.Method == ex.Method && b.Path == ex.Path && b.Argument == ex.Argument && b.Protocol == ex.Protocol && b.MediaType == ex.MediaType &&
			(ex.AllRules && b.TargetClass == profiles.ClassSecret || !ex.AllRules && slices.Contains(b.Rules, ex.RuleID))
	})
}

func scopesMeet(a, b scope) bool {
	if a.pkg != "" || b.pkg != "" {
		return true // a package works on the whole host
	}
	return linesMeet(config.Exception{Method: a.method, Path: a.path, Argument: a.field}, config.Exception{Method: b.method, Path: b.path, Argument: b.field})
}

// linesMeet: the engine applies both lines to some request and field. An
// empty method or path is any; a whole-request line reaches every field;
// field names compare in lower case, as Coraza compares exclusion keys.
func linesMeet(a, b config.Exception) bool {
	if a.Method != "" && b.Method != "" && a.Method != b.Method {
		return false
	}
	if a.Path != "" && b.Path != "" && !attackgate.PathsMeet(prefixStar(a.Path), prefixStar(b.Path)) {
		return false
	}
	return a.Argument == "" || b.Argument == "" || attackgate.FieldsMeet(a.Argument, b.Argument)
}

// prefixStar widens an attached final star ("/api/v4/post*", a prefix of any
// rest) to its whole segment ("/api/v4/*"): it meets at least everything the
// prefix meets. Profiles never use one; only a hand edit can.
func prefixStar(p string) string {
	if strings.HasSuffix(p, "*") && !strings.HasSuffix(p, "/*") {
		if i := strings.LastIndexByte(p, '/'); i >= 0 {
			return p[:i+1] + "*"
		}
	}
	return p
}

func communityName(id string, shipped map[string]profiles.Profile) string {
	if p, ok := shipped[id]; ok {
		return "a line of " + p.Name + " that this plugin version does not ship"
	}
	return "a community line of " + id
}

func otherName(s scope, shipped map[string]profiles.Profile) string {
	name := s.id
	if p, ok := shipped[s.id]; ok {
		name = p.Name
	}
	if s.pkg != "" {
		return "the CRS exclusion package of " + name
	}
	return "a line of " + name
}

func lineText(s scope) string {
	if s.pkg != "" {
		return s.pkg + ", whole host"
	}
	field := "whole request"
	if s.field != "" {
		field = "field " + s.field
	}
	return cmp.Or(s.method, "any method") + " " + cmp.Or(s.path, "any path") + ", " + field
}
