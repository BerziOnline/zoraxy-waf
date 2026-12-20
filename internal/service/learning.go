package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/fieldscope"
	"zoraxy-waf-plugin/internal/history"
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/pathscope"
	"zoraxy-waf-plugin/internal/profiles"
	"zoraxy-waf-plugin/internal/zoraxy"
)

// ErrActivationRequired rejects a plain save that would switch on a fresh
// installation: that has to go through Activate (learning or block now).
var ErrActivationRequired = errors.New("activate the WAF first: start the learning period or choose block now at your own risk")

// ErrAlreadyActive rejects a second activation.
var ErrAlreadyActive = errors.New("the WAF is already activated; change the mode in Settings")

// SuggestMethodAfter is how many reports of one method on a host it takes
// before the host list suggests allowing that method.
const SuggestMethodAfter = 3

// RouteSource lists Zoraxy's HTTP routes and the tags that route traffic
// through this plugin. *zoraxy.Client implements it.
type RouteSource interface {
	Routes(ctx context.Context) ([]zoraxy.Route, []string, error)
}

type routeCache struct {
	mu   sync.Mutex
	src  RouteSource
	list []zoraxy.Route
	tags []string
	at   time.Time
	err  string
}

// SetRouteSource connects the Zoraxy route list (nil: not available).
func (s *Service) SetRouteSource(src RouteSource) {
	s.routes.mu.Lock()
	s.routes.src = src
	s.routes.mu.Unlock()
}

// RefreshRoutes reads the route list from Zoraxy now.
func (s *Service) RefreshRoutes(ctx context.Context) {
	s.routes.mu.Lock()
	src := s.routes.src
	s.routes.mu.Unlock()
	if src == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	list, tags, err := src.Routes(ctx)
	s.routes.mu.Lock()
	defer s.routes.mu.Unlock()
	s.routes.at = s.opts.Now()
	if err != nil {
		s.routes.err = err.Error()
		return // keep the last good list
	}
	if list == nil {
		list = []zoraxy.Route{} // loaded, Zoraxy has no route
	}
	s.routes.list, s.routes.tags, s.routes.err = list, tags, ""
}

// RouteInfo is the cached Zoraxy route list as shown in the UI.
type RouteInfo struct {
	Available bool      `json:"available"` // a route source is connected
	Loaded    bool      `json:"loaded"`    // at least one list was read
	At        time.Time `json:"at,omitzero"`
	Error     string    `json:"error,omitempty"`
	Tags      []string  `json:"tags"` // tags that send traffic through the WAF
}

func (s *Service) routeSnapshot(maxAge time.Duration) ([]zoraxy.Route, RouteInfo) {
	s.routes.mu.Lock()
	stale := s.routes.src != nil && (s.routes.at.IsZero() || s.opts.Now().Sub(s.routes.at) > maxAge)
	s.routes.mu.Unlock()
	if stale && maxAge > 0 {
		s.RefreshRoutes(context.Background())
	}
	s.routes.mu.Lock()
	defer s.routes.mu.Unlock()
	info := RouteInfo{Available: s.routes.src != nil, Loaded: s.routes.list != nil, At: s.routes.at, Error: s.routes.err, Tags: append([]string{}, s.routes.tags...)}
	return append([]zoraxy.Route(nil), s.routes.list...), info
}

// MaintenanceInterval is shared by the scheduler and the admin's next-check notice.
func (s *Service) MaintenanceInterval() time.Duration {
	if s.opts.MaintenanceEvery == 0 {
		return time.Minute
	}
	return s.opts.MaintenanceEvery
}

func (s *Service) maintenanceLoop() {
	every := s.MaintenanceInterval()
	first := time.NewTimer(2 * time.Second)
	defer first.Stop()
	t := time.NewTicker(every)
	defer t.Stop()
	run := func() {
		s.RefreshRoutes(context.Background())
		s.LearningTick()
		s.learn.Flush()
	}
	for {
		select {
		case <-s.histDone:
			return
		case <-first.C:
			run()
		case <-t.C:
			run()
		}
	}
}

// Learning exposes the learning record (tests, UI).
func (s *Service) Learning() *learning.Store { return s.learn }

// resetLearning clears the learning records a save asks for and persists
// the result before the configuration is saved (see apply). It returns an
// undo for a configuration save that fails afterwards; on its own write
// error it undoes the reset itself. A failed save never costs evidence.
func (s *Service) resetLearning(before, after config.Config, r learnReset) (undo func(), err error) {
	// Hosts entering learning restart their period but keep their findings
	// (recorded in report mode, say); an explicit restart clears both.
	var entering []string
	for _, h := range s.learn.Hosts() {
		if before.Effective(h, "").Mode != config.ModeLearn && after.Effective(h, "").Mode == config.ModeLearn {
			entering = append(entering, h)
		}
	}
	hosts := append(append([]string{}, r.hosts...), entering...)
	if !r.all && len(hosts) == 0 {
		return func() {}, nil
	}
	prev := s.learn.Take(r.all, hosts)
	if r.all {
		s.learn.ResetAll()
	}
	for _, h := range entering {
		s.learn.RestartPeriod(h)
	}
	for _, h := range r.hosts {
		s.learn.Reset(h)
	}
	undo = func() {
		s.learn.Restore(prev, r.all)
		s.learn.Flush()
	}
	if err := s.learn.Flush(); err != nil {
		undo()
		return nil, fmt.Errorf("learning record not saved: %w", err)
	}
	return undo, nil
}

// Activate switches a fresh installation on: mode learn with a learning
// period of days, or mode block right away when the operator accepts the
// risk of false positives.
func (s *Service) Activate(mode string, days int, acceptRisk bool) (config.Config, error) {
	var note string
	switch mode {
	case config.ModeLearn:
		if days < 1 || days > config.MaxLearningDays {
			return config.Config{}, fmt.Errorf("learning period must be 1-%d days", config.MaxLearningDays)
		}
		note = fmt.Sprintf("Activated: learning, %d days per host.", days)
	case config.ModeBlock:
		if !acceptRisk {
			return config.Config{}, errors.New("blocking right away needs the explicit risk confirmation")
		}
		note = "Activated in block mode right away, without learning (risk accepted by the operator)."
	default:
		return config.Config{}, errors.New("activation mode must be learn or block")
	}
	return s.apply(note, learnReset{all: true}, func(c *config.Config) error {
		if !c.SetupRequired() {
			return ErrAlreadyActive
		}
		c.Mode = mode
		if mode == config.ModeLearn {
			c.Learning.Days = days
		}
		c.Learning.ActivatedAt = s.opts.Now().UTC()
		return nil
	})
}

// First writes to an alias detach the entire entry, not just the changed field.
// Copy protection and methods, but never claim a profile decision from another host.
func (s *Service) seedAlias(c *config.Config, host string) {
	if _, own := c.Hosts[host]; own {
		return
	}
	routes, _ := s.routeSnapshot(0)
	parent := ""
	for _, r := range routes {
		if r.Host == host {
			return
		}
		if slices.Contains(r.Aliases, host) {
			parent = r.Host
		}
	}
	if h, ok := c.Hosts[parent]; parent != "" && ok {
		h.Methods = slices.Clone(h.Methods)
		h.Profiles, h.DismissedProfiles = nil, nil
		c.Hosts[host] = h
	}
}

// RestartLearning puts one host back into learning with a fresh period.
func (s *Service) RestartLearning(host string) (config.Config, error) {
	host = config.CanonicalHost(host)
	if !config.ValidKey(host) || host == "/" {
		return config.Config{}, errors.New("invalid host")
	}
	// The record is cleared only if the save succeeds, and before it is
	// committed (apply), so a learning check never sees the new mode with
	// the old, expired period.
	return s.apply("Learning restarted for "+host+".", learnReset{hosts: []string{host}}, func(c *config.Config) error {
		// Restart is no way around the activation dialog.
		if c.SetupRequired() {
			return ErrActivationRequired
		}
		s.seedAlias(c, host)
		h := c.Hosts[host]
		h.Mode = config.ModeLearn
		c.Hosts[host] = h
		return nil
	})
}

type AlreadyBlocking struct{ Host string }

func (e *AlreadyBlocking) Error() string {
	return e.Host + " already started blocking. This request stays blocked until you allow it."
}

// DismissFinding marks a finding as an attack (or reopens it).
func (s *Service) DismissFinding(host, key string, dismissed bool) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	host = config.CanonicalHost(host)
	if !dismissed && s.Current().Effective(host, "").Mode == config.ModeBlock {
		return &AlreadyBlocking{host}
	}
	return s.learn.Dismiss(host, key, dismissed)
}

// FindingView is a finding with its current status.
type FindingView struct {
	Scanner            bool              `json:"scanner"`
	Evidence           FindingEvidence   `json:"evidence"`
	LocalIgnored       bool              `json:"local_ignored"`
	RecurringLoginPath bool              `json:"recurring_login_path"`
	AppContext         string            `json:"app_context,omitempty"`
	Community          *FindingCommunity `json:"community,omitempty"`
	Key                string            `json:"key"`
	learning.Finding
	ClientCount int `json:"client_count"`
	// RuleResolved tells per entry of Rules (rule and field together)
	// whether an allowed method or an exception covers it.
	RuleResolved []bool `json:"rule_resolved"`
	// ExceptionPath is the path an exception needs to cover the finding.
	ExceptionPath      string   `json:"exception_path"`
	ExceptionArguments []string `json:"exception_arguments"`
	// HandledBy/HandledVariant: an open finding whose unresolved rules a
	// protocol variant already handles (conditionalCover): the app profile's
	// name ("" = an own exception) and the variant (body-form, empty-body).
	HandledBy      string `json:"handled_by,omitempty"`
	HandledVariant string `json:"handled_variant,omitempty"`
	// Status: open (a login or the own network: real users or the
	// operator's automation; keeps the host learning), scanner (no login,
	// from the internet; does not hold the host back), dismissed (marked as an
	// attack), resolved (method allowed or exception covers it).
	Status string `json:"status"`
}

// MethodSuggestion proposes allowing a method that was reported repeatedly.
type MethodSuggestion struct {
	Method    string `json:"method"`
	Count     int    `json:"count"`
	WithLogin int    `json:"with_login"`
}

// LearnState is where a learning host stands.
type LearnState struct {
	// State: waiting (no request yet), learning (period running), held
	// (period over, open findings left), ready (blocks at the next check).
	State    string    `json:"state"`
	Since    time.Time `json:"since,omitzero"`
	Until    time.Time `json:"until,omitzero"`
	Day      int       `json:"day"`
	Days     int       `json:"days"`
	Requests uint64    `json:"requests"`
	Open     int       `json:"open"`
}

// HostStatus is one row of the host list.
type HostStatus struct {
	Host  string `json:"host"`
	Route string `json:"route,omitempty"` // Zoraxy rule when Host is an alias
	// Withdrawn: lines of a profile this host still has that the verified
	// community catalogue has withdrawn since (a task until removed).
	Withdrawn []community.WithdrawnHit `json:"withdrawn,omitempty"`
	InZoraxy  bool                     `json:"in_zoraxy"`
	Protected bool                     `json:"protected"` // a tag sends it through the WAF
	Disabled  bool                     `json:"disabled"`
	Wildcard  bool                     `json:"wildcard"`
	Tags      []string                 `json:"tags,omitempty"`
	SeenOnly  bool                     `json:"seen_only"` // known from traffic, not from Zoraxy
	Mode      string                   `json:"mode"`      // effective
	Inherited bool                     `json:"inherited"`
	Override  *config.HostOverride     `json:"override,omitempty"`
	Methods   []string                 `json:"methods"`
	Learning  *LearnState              `json:"learning,omitempty"`
	Requests  uint64                   `json:"requests"`
	// PartialH24: requests of the last 24 hours that reached the host partly inspected.
	PartialH24 *history.Partial   `json:"partial_h24,omitempty"`
	Findings   []FindingView      `json:"findings"`
	Open       int                `json:"open"`
	Suggest    []MethodSuggestion `json:"suggest_methods"`
	Dropped    int                `json:"dropped_findings,omitempty"`
	// DroppedLogin: findings with a login that could not be kept; they hold
	// the host like open findings until learning is restarted.
	DroppedLogin int `json:"dropped_login,omitempty"`
	// LocalIgnored: many findings come from private addresses, so Zoraxy
	// probably sees no real client addresses; they do not hold the host.
	LocalIgnored  bool  `json:"local_ignored,omitempty"`
	UpstreamPorts []int `json:"upstream_ports,omitempty"`
	// Upstreams: where Zoraxy forwards the host, each with the addresses its
	// name resolves to (shown beside the host name; empty while unknown).
	Upstreams         []Upstream          `json:"upstreams,omitempty"`
	SuggestedProfiles []ProfileSuggestion `json:"suggested_profiles"`
	AppliedProfiles   []ProfileState      `json:"applied_profiles"`
	DismissedProfiles []string            `json:"dismissed_profiles"`
}

// Upstream is one origin of a host as Zoraxy forwards to it.
type Upstream struct {
	Address string   `json:"address"`       // as set in Zoraxy (host:port)
	IPs     []string `json:"ips,omitempty"` // what its host part resolves to
}

func upstreams(list []string) []Upstream {
	out := make([]Upstream, 0, len(list))
	for _, a := range list {
		out = append(out, Upstream{Address: a})
	}
	return out
}

// LearningSummary counts the hosts the WAF inspects by learning state.
type LearningSummary struct {
	Hosts    int       `json:"hosts"`
	Learning int       `json:"learning"` // waiting + learning + held + ready
	Held     int       `json:"held"`
	Blocking int       `json:"blocking"`
	Report   int       `json:"report"` // report only, never blocks
	Off      int       `json:"off"`    // tagged, but inspection switched off
	Open     int       `json:"open"`
	NextHost string    `json:"next_host,omitempty"`
	NextAt   time.Time `json:"next_at,omitzero"`
	NextOpen int       `json:"next_open,omitempty"` // open findings of NextHost
}

// ruleResolved: the method rule is resolved by allowing the method on the
// host, any other rule by an active exception that covers this request.
func ruleResolved(c config.Config, eff config.Effective, host string, f *learning.Finding, r learning.Rule, now time.Time) bool {
	if f.LimitKind != "" {
		return limitFindingResolved(c, host, f, now)
	}
	if r.ID == learning.NoRuleID {
		return false
	}
	if r.ID == config.MethodRuleID && eff.AllowsMethod(f.Method) {
		return true
	}
	for _, ex := range c.Exceptions {
		if c.InForce(ex, now) && exceptionCovers(ex, host, f, r) {
			return true
		}
	}
	return false
}

// conditionalCover: a protocol variant (content-type label accepted while the
// body is strictly parsed, or a request without body) keeps flagging every
// request that does not fit it. Old findings do not record body framing, and
// "nothing seen since" is no proof (a held host graduates and blocked requests
// never reopen a finding), so the variant never resolves a
// finding. It only tells the decision that the profile already handles the
// fitting requests, so "Keep blocking" is the administrator's one-click answer
// (Mattermost 5 "mark as unread" otherwise stays an open decision).
//
// Known limits of this hint: the finding's policy key
// stands for the request host (an alias grouped under its route), and
// CreatedAt is the save time, not when the engine first applied the variant.
func conditionalCover(c config.Config, host string, f *learning.Finding, r learning.Rule, now time.Time) (config.Exception, bool) {
	if f.LastSeen.IsZero() || r.Argument != "" {
		return config.Exception{}, false
	}
	for _, ex := range c.Exceptions {
		if ex.Protocol == "" || ex.RuleID != r.ID || ex.CreatedAt.IsZero() || f.LastSeen.After(ex.CreatedAt) || !c.InForce(ex, now) || !pathscope.Covers(ex.Path, f.Path) {
			continue
		}
		scope := ex
		scope.Path = ""
		if scope.MatchesScope(host, "", f.Method, "") {
			return ex, true
		}
	}
	return config.Exception{}, false
}

// handledHint: every rule of the finding that is still unresolved is handled
// by a protocol variant (and nothing of it was seen since the variant came
// into force); returns the profile name and the variant for the decision text.
func handledHint(c config.Config, host string, f *learning.Finding, resolved []bool, now time.Time) (string, string) {
	if c.Engine != config.EngineCoraza { // only Coraza applies exceptions
		return "", ""
	}
	var first config.Exception
	for i, rl := range f.Rules {
		if resolved[i] {
			continue
		}
		ex, ok := conditionalCover(c, host, f, rl, now)
		if !ok || first.Protocol != "" && (ex.Protocol != first.Protocol || ex.Source != first.Source) {
			return "", "" // one sentence names one handler and one body condition
		}
		if first.Protocol == "" {
			first = ex
		}
	}
	if first.Protocol == "" {
		return "", ""
	}
	return handledBy(first), first.Protocol
}

// handledBy names what decides a finding conditionally: the app profile of the
// variant ("Mattermost"), or "" for an exception of the administrator.
func handledBy(ex config.Exception) string {
	id, _, ok := strings.Cut(strings.TrimPrefix(ex.Source, "profile:"), "@")
	if !ok || !strings.HasPrefix(ex.Source, "profile:") {
		return ""
	}
	if p, found := profiles.Get(id); found {
		return p.Name
	}
	return id
}

// exceptionCovers reports whether an exception covers every request of a
// finding. Placeholders require pattern containment, not an exact example
// match; a terminal exception star deliberately keeps legacy prefix semantics.
func exceptionCovers(ex config.Exception, host string, f *learning.Finding, r learning.Rule) bool {
	// Old findings store neither body framing nor observed Content-Type. A
	// conditional exception cannot prove that every request in the group is covered.
	if ex.Protocol != "" {
		return false
	}
	switch {
	case ex.AllRules:
		// A field without inspection covers every rule, only in that field.
		if ex.Argument == "" || ex.Argument != r.Argument {
			return false
		}
	case ex.RuleID == config.FieldLimitRuleURL && r.ID == config.FieldLimitRuleBody && ex.Argument == "":
		// The exception for the URL rule lifts the field limit of the body too.
	case ex.RuleID != r.ID || (ex.Argument != "" && !fieldscope.Matches(ex.Argument, r.Argument)):
		return false
	}
	if !pathscope.Covers(ex.Path, f.Path) {
		return false
	}
	// Check host/method independently after proving pattern containment.
	ex.Path = ""
	return ex.MatchesScope(host, "", f.Method, "")
}

// ExceptionPath preserves the learned pattern; interior ID placeholders must
// not widen a local exception into a prefix covering unrelated endpoints.
func ExceptionPath(pattern string) string { return pattern }

func findingStatus(c config.Config, eff config.Effective, host string, f *learning.Finding, localHolds bool, now time.Time) string {
	resolved := len(f.Rules) > 0
	for _, r := range f.Rules {
		if !ruleResolved(c, eff, host, f, r, now) {
			resolved = false
		}
	}
	switch {
	case resolved:
		return "resolved"
	case f.Dismissed:
		return "dismissed"
	case f.LimitKind != "" || f.WithLogin > 0 || (f.Local > 0 && localHolds):
		return "open"
	}
	return "scanner"
}

// HostStatuses lists every host the WAF knows: Zoraxy routes (and their
// aliases), configured overrides and hosts seen in traffic. maxAge > 0
// refreshes a route list older than that first.
func (s *Service) HostStatuses(maxAge time.Duration) ([]HostStatus, RouteInfo) {
	c := s.Current()
	routes, info := s.routeSnapshot(maxAge)
	now := s.opts.Now()
	rows := hostStatuses(c, routes, info, s.learn.Snapshot(), now)
	for i := range rows {
		for j := range rows[i].Upstreams {
			u := &rows[i].Upstreams[j]
			host := u.Address
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			u.IPs = s.opts.Names.Addrs(host)
		}
	}
	// Counted under the key the policy resolved for the request (host or
	// Zoraxy rule), which is also the row's name.
	partial := map[string]history.Partial{}
	for _, p := range s.hist.PartialWindow(now.Add(-23*time.Hour), now.Add(time.Hour)) {
		partial[p.Host] = p.Partial
	}
	byFinding := map[string][]events.Event{}
	retained := s.ev.List(events.Filter{Limit: 10000})
	var cutoff time.Time
	if len(retained) == 10000 {
		cutoff = retained[len(retained)-1].Time
	}
	for _, ev := range retained {
		key := ev.Host + " " + ev.Method
		byFinding[key] = append(byFinding[key], ev)
		if ev.RouteID != "" && ev.RouteID != ev.Host {
			routeKey := ev.RouteID + " " + ev.Method
			byFinding[routeKey] = append(byFinding[routeKey], ev)
		}
	}
	var shield *community.ClientStatus
	offers := map[string]profiles.Profile{}
	if s.community != nil {
		st := s.community.Status()
		shield = &st
		if st.CatalogueReady {
			for _, p := range st.Profiles {
				if o, ok := community.OfferedProfile(p); ok {
					offers[o.ID] = o
				}
			}
		}
	}
	withdrawn := map[string][]community.WithdrawnHit{}
	if shield != nil && shield.CatalogueReady {
		for _, h := range withdrawnHits(c, shield.Withdrawn) {
			withdrawn[h.Host] = append(withdrawn[h.Host], h)
		}
	}
	for i := range rows {
		rows[i].Withdrawn = withdrawn[rows[i].Host]
		if len(offers) > 0 {
			communityProfiles(&rows[i], c, offers, shield.CatalogueToken, now)
		}
		for j := range rows[i].Findings {
			f := &rows[i].Findings[j]
			scope := f.Finding
			if cutoff.After(scope.FirstSeen) {
				scope.FirstSeen = cutoff
			}
			f.Evidence = findingEvidence(scope, byFinding[rows[i].Host+" "+f.Method], rows[i].LocalIgnored)
			if shield != nil {
				f.Community = findingCommunity(rows[i], *f, *shield)
			}
		}
		if p, ok := partial[rows[i].Host]; ok {
			rows[i].PartialH24 = &p
		}
	}
	return rows, info
}

func hostStatuses(c config.Config, routes []zoraxy.Route, info RouteInfo, rec map[string]learning.Host, now time.Time) []HostStatus {
	rows := map[string]*HostStatus{}
	add := func(host string) *HostStatus {
		if r := rows[host]; r != nil {
			return r
		}
		r := &HostStatus{Host: host, Wildcard: strings.Contains(host, "*")}
		rows[host] = r
		return r
	}
	// Primary hosts first: an alias never turns another route's primary
	// host (or its own) into an alias.
	for _, rt := range routes {
		r := add(rt.Host)
		r.InZoraxy, r.Protected, r.Disabled, r.Tags, r.Route = true, rt.Protected, rt.Disabled, slices.Clone(rt.Tags), ""
		r.UpstreamPorts = slices.Clone(rt.UpstreamPorts)
		r.Upstreams = upstreams(rt.Upstreams)
	}
	for _, rt := range routes {
		for _, h := range rt.Aliases {
			if r := rows[h]; r != nil && r.InZoraxy && r.Route == "" {
				continue
			}
			r := add(h)
			r.InZoraxy, r.Protected, r.Disabled, r.Tags, r.Route = true, rt.Protected, rt.Disabled, slices.Clone(rt.Tags), rt.Host
			r.UpstreamPorts = slices.Clone(rt.UpstreamPorts)
			r.Upstreams = upstreams(rt.Upstreams)
		}
	}
	for h := range c.Hosts {
		if h != "/" {
			add(h)
		}
	}
	for _, p := range c.PathBudgets {
		add(p.Host)
	}
	for _, h := range c.InvertFailureHosts {
		if h != "/" {
			add(h)
		}
	}
	for h := range rec {
		add(h)
	}
	out := make([]HostStatus, 0, len(rows))
	for _, r := range rows {
		if !r.InZoraxy {
			// A host with traffic is inspected by definition. Without a route
			// list nothing is known about tags, so a configured host counts
			// as inspected; with a list, an override for a host Zoraxy does
			// not route and that never had traffic is a leftover.
			_, seen := rec[r.Host]
			_, configured := c.Hosts[r.Host]
			r.SeenOnly = seen
			r.Protected = seen || (configured && !info.Loaded)
		}
		eff := c.Effective(r.Host, r.Route) // same route fallback as the inspection path
		r.Mode = eff.Mode
		r.Methods = append([]string{}, eff.Methods...)
		if o, ok := c.Hosts[r.Host]; ok {
			oc := o
			r.Override = &oc
			r.Inherited = o.Mode == "" || o.Mode == config.ModeInherit
		} else {
			r.Inherited = true
		}
		hr, has := rec[r.Host]
		methodHits := map[string]*MethodSuggestion{}
		if has {
			r.Requests, r.Dropped, r.DroppedLogin = hr.Requests, hr.Dropped, hr.DroppedLogin
			r.Open = hr.DroppedLogin // lost login evidence holds like an open finding
			localHolds := learning.LocalHolds(hr)
			r.LocalIgnored = !localHolds
			for _, k := range learning.SortedKeys(hr) {
				f := hr.Findings[k]
				st := findingStatus(c, eff, r.Host, f, localHolds, now)
				if st == "open" {
					r.Open++
				}
				if f.HasRule(config.MethodRuleID) && !eff.AllowsMethod(f.Method) && config.ValidMethod(f.Method) {
					m := methodHits[f.Method]
					if m == nil {
						m = &MethodSuggestion{Method: f.Method}
						methodHits[f.Method] = m
					}
					m.Count += f.Count
					m.WithLogin += f.WithLogin
				}
				fv := FindingView{Key: k, Finding: *f, ClientCount: len(f.Clients), Status: st, RuleResolved: make([]bool, len(f.Rules)), ExceptionPath: ExceptionPath(f.Path)}
				fv.Scanner = events.ScannerRules(f.Rules, func(r learning.Rule) int { return r.ID })
				fv.ExceptionArguments = make([]string, len(f.Rules))
				fv.LocalIgnored = r.LocalIgnored
				fv.RecurringLoginPath = hr.Paths[f.Path]-f.WithLogin >= 2
				fv.AppContext = findingAppContext(c, r.Host, f.Path)
				for i, rl := range f.Rules {
					fv.ExceptionArguments[i] = rl.Argument
					if normalized, err := fieldscope.Normalize(rl.Argument); err == nil {
						fv.ExceptionArguments[i] = normalized
					}
					fv.RuleResolved[i] = ruleResolved(c, eff, r.Host, f, rl, now)
				}
				if st == "open" {
					fv.HandledBy, fv.HandledVariant = handledHint(c, r.Host, f, fv.RuleResolved, now)
				}
				r.Findings = append(r.Findings, fv)
			}
		}
		decorateProfiles(r, c, hr, now)
		if r.Findings == nil {
			r.Findings = []FindingView{}
		}
		r.Suggest = []MethodSuggestion{}
		for _, m := range methodHits {
			if m.Count >= SuggestMethodAfter {
				r.Suggest = append(r.Suggest, *m)
			}
		}
		sort.Slice(r.Suggest, func(i, j int) bool { return r.Suggest[i].Method < r.Suggest[j].Method })
		if eff.Mode == config.ModeLearn && r.Protected && !r.Disabled && !r.Wildcard { // a wildcard route learns through its hosts, as in SummarizeLearning
			ls := &LearnState{State: "waiting", Days: c.Learning.Days, Open: r.Open, Requests: r.Requests}
			if has && !hr.Since.IsZero() {
				ls.Since = hr.Since
				ls.Until = hr.Since.Add(time.Duration(c.Learning.Days) * 24 * time.Hour)
				ls.Day = int(now.Sub(hr.Since)/(24*time.Hour)) + 1
				if ls.Day > ls.Days {
					ls.Day = ls.Days
				}
				switch {
				case now.Before(ls.Until):
					ls.State = "learning"
				case ls.Open > 0:
					ls.State = "held"
				default:
					ls.State = "ready"
				}
			}
			r.Learning = ls
		}
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// Summarize counts the inspected hosts by learning state.
func SummarizeLearning(rows []HostStatus) LearningSummary {
	var s LearningSummary
	for _, r := range rows {
		if !r.Protected || r.Disabled || r.Wildcard {
			continue
		}
		s.Hosts++
		s.Open += r.Open
		switch {
		case r.Learning != nil:
			s.Learning++
			if r.Learning.State == "held" {
				s.Held++
			}
			if !r.Learning.Until.IsZero() && (s.NextAt.IsZero() || r.Learning.Until.Before(s.NextAt)) && r.Learning.State == "learning" {
				s.NextAt, s.NextHost, s.NextOpen = r.Learning.Until, r.Host, r.Open
			}
		case r.Mode == config.ModeBlock:
			s.Blocking++
		case r.Mode == config.ModeReport:
			s.Report++
		case r.Mode == config.ModeOff:
			s.Off++
		}
	}
	return s
}

// LearningTick switches every host whose learning period is over and that
// has no open finding to block, one audited revision per host. It returns
// the hosts switched.
func (s *Service) LearningTick() []string {
	rows, _ := s.HostStatuses(0)
	var done []string
	for _, r := range rows {
		if r.Learning == nil || r.Learning.State != "ready" || !config.ValidKey(r.Host) || r.Host == "/" || r.Wildcard {
			continue
		}
		if s.graduate(r.Host, r.Learning) == nil {
			done = append(done, r.Host)
		}
	}
	return done
}

// graduate switches one ready host to block. It decides again under
// applyMu and refuses a host that is gone or no longer ready.
func (s *Service) graduate(host string, ls *LearnState) error {
	{
		note := fmt.Sprintf("Learning finished for %s after %d days: %d requests checked, no decisions open. The host now blocks attacks.", host, ls.Days, ls.Requests)
		_, err := s.ApplyNote(note, func(c *config.Config) error {
			// Decide again under applyMu with the current configuration and
			// record: a restart, a new finding, a removed exception or a longer
			// period since the first look must stop the switch.
			now := s.opts.Now()
			routes, info := s.routeSnapshot(0)
			ready := false
			for _, cur := range hostStatuses(*c, routes, info, s.learn.Snapshot(), now) {
				if cur.Host == host {
					ready = cur.Learning != nil && cur.Learning.State == "ready"
				}
			}
			if !ready {
				return errors.New("host no longer ready")
			}
			s.seedAlias(c, host)
			h := c.Hosts[host]
			h.Mode = config.ModeBlock
			c.Hosts[host] = h
			return nil
		})
		return err
	}
}
