// Package config holds the plugin's persisted configuration, its validation
// and the derived per-host effective policy.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/fieldscope"
	"zoraxy-waf-plugin/internal/pathscope"
	"zoraxy-waf-plugin/internal/profiles"
	"zoraxy-waf-plugin/internal/protocolscope"
)

const (
	EngineCoraza   = "coraza"
	EngineCrowdSec = "crowdsec"

	ModeInherit = "inherit"
	ModeOff     = "off"
	ModeReport  = "report"
	ModeBlock   = "block"
	// ModeLearn records like report until the host's learning period is over
	// and no open finding points at real users; then the host is switched to
	// block (an audited configuration change). Hosts that appear later learn
	// on their own clock, starting with their first request.
	ModeLearn = "learn"

	// MethodRuleID is the OWASP CRS method-enforcement rule. It reports every
	// method outside tx.allowed_methods (CRS default: GET HEAD POST OPTIONS).
	MethodRuleID = 911100
)

// CRSMethods are the methods the OWASP CRS allows by default on every host.
var CRSMethods = []string{"GET", "HEAD", "POST", "OPTIONS"}

// MaxBodyKBLimit is the largest body prefix Zoraxy hands a plugin (KiB), the
// in-memory body size of Coraza's recommended configuration.
const MaxBodyKBLimit = 128

// MaxTimeoutMS bounds waiting plus inspecting for one request. Zoraxy gives
// a sniff call 3 s; past that the request passes uninspected whatever the
// host's failure policy says, so the plugin has to decide before.
const MaxTimeoutMS = 2500

// AppMethods is the "App / API" preset: REST verbs used by web apps such as
// chat, photo or identity servers. Websites normally need none of them.
var AppMethods = []string{"PUT", "PATCH", "DELETE"}

// forbiddenMethods have no purpose behind a reverse proxy and are never
// allowed per host: TRACE reflects requests (cross-site tracing), CONNECT
// opens tunnels.
var forbiddenMethods = map[string]bool{"TRACE": true, "CONNECT": true}

const maxHostMethods = 16

// IsCRSMethod reports whether m is allowed by the CRS default on every host.
func IsCRSMethod(m string) bool {
	for _, x := range CRSMethods {
		if x == m {
			return true
		}
	}
	return false
}

// ValidMethod reports whether m may be allowed per host: an uppercase HTTP
// method token (A-Z and -), 3-20 characters, not in the CRS default and
// not TRACE/CONNECT.
func ValidMethod(m string) bool {
	if len(m) < 3 || len(m) > 20 || forbiddenMethods[m] || IsCRSMethod(m) {
		return false
	}
	for _, c := range m {
		if (c < 'A' || c > 'Z') && c != '-' {
			return false
		}
	}
	return true
}

type CorazaSettings struct {
	ParanoiaLevel    int `json:"paranoia_level"`
	AnomalyThreshold int `json:"anomaly_threshold"`
}

type CrowdSecSettings struct {
	URL       string `json:"url"`
	APIKey    string `json:"api_key"`
	TimeoutMS int    `json:"timeout_ms"`
}

type EventSettings struct {
	RingSize  int `json:"ring_size"`
	MaxFileKB int `json:"max_file_kb"`
	MaxFiles  int `json:"max_files"`
}

type HostOverride struct {
	URLFieldOverflow   string `json:"url_field_overflow,omitempty"`
	StructuredOversize string `json:"structured_oversize,omitempty"`
	UploadOversize     string `json:"upload_oversize,omitempty"`
	MaxFields          int    `json:"max_fields,omitempty"`
	FieldOverflow      string `json:"field_overflow,omitempty"`
	Mode               string `json:"mode"`
	MaxBodyKB          int    `json:"max_body_kb,omitempty"`
	BodyTimeoutMS      int    `json:"body_timeout_ms,omitempty"`
	ParanoiaLevel      int    `json:"paranoia_level,omitempty"`
	// Methods are allowed on this host in addition to CRSMethods, e.g.
	// AppMethods for an app with a REST API. Empty: CRS default only.
	Methods           []string         `json:"methods,omitempty"`
	Profiles          []AppliedProfile `json:"profiles,omitempty"`
	DismissedProfiles []string         `json:"dismissed_profiles,omitempty"`
}

// AppliedProfile pins an admin decision; newer catalogue versions are never automatic.
type AppliedProfile struct {
	ID           string   `json:"id"`
	Version      int      `json:"version"`
	ExceptionIDs []string `json:"exception_ids,omitempty"`
	PluginCommit string   `json:"plugin_commit,omitempty"`
}

// LearningSettings control the learning period that comes before blocking.
type LearningSettings struct {
	// Days a host learns (from its first request) before it may block.
	Days int `json:"days"`
	// ActivatedAt is set once, when the WAF is first switched on through the
	// activation dialog. Zero together with mode off means "never set up".
	ActivatedAt time.Time `json:"activated_at,omitzero"`
}

type Exception struct {
	ExactHost  bool   `json:"exact_host,omitempty"`  // Manual legacy rules also match route IDs; event decisions do not.
	PathSyntax int    `json:"path_syntax,omitempty"` // persisted opt-in for interior placeholders
	Protocol   string `json:"protocol,omitempty"`
	MediaType  string `json:"media_type,omitempty"`
	ID         string `json:"id"`
	RuleID     int    `json:"rule_id"`
	// AllRules: no CRS rule inspects the named field (rule_id 0). Only for a
	// field that carries a random secret, on one exact path and a body method.
	AllRules  bool      `json:"all_rules,omitempty"`
	Host      string    `json:"host"`
	Method    string    `json:"method,omitempty"`
	Path      string    `json:"path,omitempty"`
	Argument  string    `json:"argument,omitempty"`
	Reason    string    `json:"reason"`
	Source    string    `json:"source,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// ExpiresAt is the review date. NoExpiry instead: the exception never
	// expires (then ExpiresAt is absent). Exactly one of the two is set, so
	// a lost date can never turn an exception into a permanent one.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	NoExpiry  bool      `json:"no_expiry,omitempty"`
}

type Config struct {
	URLFieldOverflow   string                  `json:"url_field_overflow"`
	StructuredOversize string                  `json:"structured_oversize"`
	UploadOversize     string                  `json:"upload_oversize"`
	PathBudgets        []PathBudget            `json:"path_budgets"`
	SchemaVersion      int                     `json:"schema_version"`
	Revision           uint64                  `json:"revision"`
	Engine             string                  `json:"engine"`
	Mode               string                  `json:"mode"`
	FailClosed         bool                    `json:"fail_closed"`
	InvertFailureHosts []string                `json:"invert_failure_hosts"`
	MaxBodyKB          int                     `json:"max_body_kb"`
	MaxFields          int                     `json:"max_fields"`
	FieldOverflow      string                  `json:"field_overflow"`
	BodyTimeoutMS      int                     `json:"body_timeout_ms"`
	MaxConcurrent      int                     `json:"max_concurrent"`
	RejectOversize     bool                    `json:"reject_oversize"`
	Coraza             CorazaSettings          `json:"coraza"`
	CrowdSec           CrowdSecSettings        `json:"crowdsec"`
	Hosts              map[string]HostOverride `json:"hosts"`
	Exceptions         []Exception             `json:"exceptions"`
	// ExpiredExceptions says what an exception does after its expiry date:
	// ExpiredKeep (it stays in force and is marked for review) or
	// ExpiredDisable (its rule applies again).
	ExpiredExceptions string           `json:"expired_exceptions"`
	Events            EventSettings    `json:"events"`
	Alerts            alerts.Settings  `json:"alerts"`
	Learning          LearningSettings `json:"learning"`
	// GCTarget is the Go GC target of the plugin process ("Speed" setting):
	// how far plugin memory may grow before freed request data is cleaned up.
	// Higher = fewer clean-ups = more requests/s for more RAM. Same rules and
	// decisions. One of GCTargets; the Speed setting shows lab values for each.
	GCTarget int `json:"gc_target"`
}

type Effective struct {
	URLMaxFields       int
	URLFieldOverflow   string
	StructuredOversize string
	UploadOversize     string
	PathBudgetID       string
	MaxFields          int
	FieldOverflow      string
	Key                string
	Mode               string
	FailClosed         bool
	RejectOversize     bool
	MaxBodyKB          int
	BodyTimeoutMS      int
	ParanoiaLevel      int
	// Methods are the host's extra allowed methods (never the CRS default).
	Methods []string
}

const (
	SchemaVersion = 1
	// DefaultExceptionLife is the expiry a new exception is offered (the
	// editor) or gets (a service profile). Any date or no expiry is valid.
	DefaultExceptionLife = 365 * 24 * time.Hour
	ExpiredKeep          = "keep"
	ExpiredDisable       = "disable"
	DefaultLearningDays  = 7
	MaxLearningDays      = 90
	maxHosts             = 1000
	maxExceptions        = 1000
	maxInversionEntries  = 1000
)

// Default is the fresh-install configuration: inspection off globally,
// Coraza CRS PL1 ready for explicit host enrolment.
func Default() Config {
	return Config{
		SchemaVersion:      SchemaVersion,
		Engine:             EngineCoraza,
		Mode:               ModeOff,
		InvertFailureHosts: []string{},
		MaxBodyKB:          64, // larger bodies make single worst-case requests slow to inspect
		MaxFields:          FieldLimit,
		FieldOverflow:      FieldOverflowBlock,
		URLFieldOverflow:   URLFieldOverflowBlock,
		StructuredOversize: OversizeReject,
		UploadOversize:     OversizeReject,
		PathBudgets:        []PathBudget{},
		BodyTimeoutMS:      2000,
		MaxConcurrent:      16,
		Coraza:             CorazaSettings{ParanoiaLevel: 1, AnomalyThreshold: 5},
		CrowdSec:           CrowdSecSettings{TimeoutMS: 500},
		Hosts:              map[string]HostOverride{},
		Exceptions:         []Exception{},
		ExpiredExceptions:  ExpiredKeep,
		Events:             EventSettings{RingSize: 1000, MaxFileKB: 10240, MaxFiles: 3},
		Alerts:             alerts.Defaults(),
		Learning:           LearningSettings{Days: DefaultLearningDays},
		GCTarget:           DefaultGCTarget,
	}
}

// GCTargets are the selectable "Speed" levels; DefaultGCTarget is the default.
var GCTargets = []int{100, 200, 400, 800}

const DefaultGCTarget = 400

func validGCTarget(v int) bool {
	for _, t := range GCTargets {
		if v == t {
			return true
		}
	}
	return false
}

func validMode(m string) bool {
	return m == ModeOff || m == ModeReport || m == ModeBlock || m == ModeLearn
}

// SetupRequired reports a fresh installation that was never switched on:
// everything is off and the activation dialog has not been used. Such a
// configuration may only be switched on through Activate (learning period
// or "block now" at the operator's own risk), not by a plain save.
func (c Config) SetupRequired() bool {
	if !c.Learning.ActivatedAt.IsZero() || c.Mode != ModeOff {
		return false
	}
	for _, h := range c.Hosts {
		if h.Mode != ModeOff && h.Mode != ModeInherit && h.Mode != "" {
			return false
		}
	}
	return true
}

// ValidKey reports whether k is an acceptable host / route identity:
// lowercase, no whitespace or path, at most 253 bytes. The explicit `/`
// sentinel identifies the default site, not a path prefix. Wildcard route IDs
// such as "*.example.com" are literal identities, never patterns.
func ValidKey(k string) bool {
	if k == "/" {
		return true
	}
	if k == "" || len(k) > 253 {
		return false
	}
	for _, c := range k {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case strings.ContainsRune(".-_*:", c): // IPv6 without brackets, as CanonicalHost compares it
		default:
			return false
		}
	}
	return true
}

// SniffBodyKB is the body prefix the plugin asks Zoraxy for: the largest
// body size set globally or for any host, so every host gets what it needs.
func (c Config) SniffBodyKB() int {
	kb := c.MaxBodyKB
	for _, h := range c.Hosts {
		if h.MaxBodyKB > kb {
			kb = h.MaxBodyKB
		}
	}
	return min(max(kb, 1), MaxBodyKBLimit)
}

func (c Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if err := c.validateFieldPolicies(); err != nil {
		errs = append(errs, err)
	}
	if c.SchemaVersion != SchemaVersion {
		add("schema_version must be %d", SchemaVersion)
	}
	if c.Engine != EngineCoraza && c.Engine != EngineCrowdSec {
		add("engine must be coraza or crowdsec")
	}
	if !validMode(c.Mode) {
		add("mode must be off, learn, report or block")
	}
	if c.Learning.Days < 1 || c.Learning.Days > MaxLearningDays {
		add("learning.days must be 1-%d", MaxLearningDays)
	}
	if c.MaxBodyKB < 1 || c.MaxBodyKB > MaxBodyKBLimit {
		add("max_body_kb must be 1-%d", MaxBodyKBLimit)
	}
	if c.BodyTimeoutMS < 100 || c.BodyTimeoutMS > MaxTimeoutMS {
		add("body_timeout_ms must be 100-%d", MaxTimeoutMS)
	}
	if c.MaxConcurrent < 1 || c.MaxConcurrent > 1024 {
		add("max_concurrent must be 1-1024")
	}
	if !validGCTarget(c.GCTarget) {
		add("gc_target must be 100, 200, 400 or 800")
	}
	if c.Coraza.ParanoiaLevel < 1 || c.Coraza.ParanoiaLevel > 4 {
		add("coraza.paranoia_level must be 1-4")
	}
	if c.Coraza.AnomalyThreshold < 1 || c.Coraza.AnomalyThreshold > 1000 {
		add("coraza.anomaly_threshold must be 1-1000")
	}
	if c.ExpiredExceptions != ExpiredKeep && c.ExpiredExceptions != ExpiredDisable {
		add("expired_exceptions must be keep or disable")
	}
	if err := c.Alerts.Validate(); err != nil {
		errs = append(errs, err)
	}
	if c.Events.RingSize < 100 || c.Events.RingSize > 10000 {
		add("events.ring_size must be 100-10000")
	}
	if c.Events.MaxFileKB < 64 || c.Events.MaxFileKB > 102400 {
		add("events.max_file_kb must be 64-102400")
	}
	if c.Events.MaxFiles < 1 || c.Events.MaxFiles > 20 {
		add("events.max_files must be 1-20")
	}
	if len(c.Hosts) > maxHosts {
		add("too many host overrides")
	}
	for k, h := range c.Hosts {
		if !ValidKey(k) {
			add("host key %q must be a lowercase host or route id", k)
		}
		if h.Mode != ModeInherit && !validMode(h.Mode) {
			add("host %q: mode must be inherit, off, learn, report or block", k)
		}
		seenProfile := map[string]bool{}
		for _, p := range h.Profiles {
			if p.PluginCommit != "" && !commitRX.MatchString(p.PluginCommit) {
				add("host %q: invalid plugin commit", k)
			}
			if len(p.ExceptionIDs) > maxExceptions {
				add("host %q: too many owned exceptions", k)
			}
			owned := map[string]bool{}
			for _, id := range p.ExceptionIDs {
				if id == "" || len(id) > 64 || owned[id] {
					add("host %q: invalid owned exception", k)
				}
				owned[id] = true
			}
		}
		for _, p := range h.Profiles {
			if !profiles.ValidID(p.ID) || p.Version < 1 || seenProfile[p.ID] {
				add("host %q: invalid applied profile", k)
			}
			seenProfile[p.ID] = true
		}
		seenDismissed := map[string]bool{}
		for _, id := range h.DismissedProfiles {
			if !profiles.ValidID(id) || seenDismissed[id] {
				add("host %q: invalid dismissed profile", k)
			}
			seenDismissed[id] = true
		}
		if len(h.Profiles) > 64 || len(h.DismissedProfiles) > 64 {
			add("host %q: too many profiles", k)
		}
		if len(h.Methods) > maxHostMethods {
			add("host %q: at most %d extra methods", k, maxHostMethods)
		}
		seenMethod := map[string]bool{}
		for _, m := range h.Methods {
			if !ValidMethod(m) {
				add("host %q: method %q must be an uppercase HTTP method outside GET HEAD POST OPTIONS (TRACE and CONNECT are never allowed)", k, m)
			}
			if seenMethod[m] {
				add("host %q: duplicate method %q", k, m)
			}
			seenMethod[m] = true
		}
		if h.MaxBodyKB != 0 && (h.MaxBodyKB < 1 || h.MaxBodyKB > MaxBodyKBLimit) {
			add("host %q: max_body_kb must be 1-%d", k, MaxBodyKBLimit)
		}
		if h.BodyTimeoutMS != 0 && (h.BodyTimeoutMS < 100 || h.BodyTimeoutMS > MaxTimeoutMS) {
			add("host %q: body_timeout_ms must be 100-%d", k, MaxTimeoutMS)
		}
		if h.ParanoiaLevel < 0 || h.ParanoiaLevel > 4 {
			add("host %q: paranoia_level must be 1-4 or 0 to inherit", k)
		}
	}
	if len(c.InvertFailureHosts) > maxInversionEntries {
		add("too many invert_failure_hosts entries")
	}
	for _, k := range c.InvertFailureHosts {
		if !ValidKey(k) {
			add("invert_failure_hosts entry %q must be an exact lowercase host or route id", k)
		}
	}
	if len(c.Exceptions) > maxExceptions {
		add("too many exceptions")
	}
	ids := map[string]bool{}
	for _, e := range c.Exceptions {
		if err := e.validate(); err != nil {
			add("exception %q: %v", e.ID, err)
		}
		if ids[e.ID] {
			add("duplicate exception id %q", e.ID)
		}
		ids[e.ID] = true
	}
	if c.Engine == EngineCrowdSec || c.CrowdSec.URL != "" {
		if err := ValidateCrowdSecURL(c.CrowdSec.URL); err != nil {
			add("crowdsec.url: %v", err)
		}
		if c.CrowdSec.APIKey == "" || len(c.CrowdSec.APIKey) > 512 || strings.ContainsAny(c.CrowdSec.APIKey, "\r\n") {
			add("crowdsec.api_key is required (max 512 bytes, single line)")
		}
	}
	if c.CrowdSec.TimeoutMS < 20 || c.CrowdSec.TimeoutMS > 5000 {
		add("crowdsec.timeout_ms must be 20-5000")
	}
	if len(errs) > 0 {
		return ValidationError{errors.Join(errs...)}
	}
	return nil
}

// ValidationError: the configuration breaks a rule. Its text names fields
// and limits, never values of secrets, so the UI may show it.
type ValidationError struct{ Err error }

func (v ValidationError) Error() string { return v.Err.Error() }
func (v ValidationError) Unwrap() error { return v.Err }

// ValidateCrowdSecURL allows plain HTTP only to literal loopback addresses
// and requires TLS for anything else. Credentials in the URL are rejected.
func ValidateCrowdSecURL(raw string) error {
	if raw == "" {
		return errors.New("required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("not a valid URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return errors.New("must not contain credentials, query or fragment")
	}
	if u.Hostname() == "" {
		return errors.New("host required")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return errors.New("plain http is only allowed to a literal loopback address; use https for remote AppSec")
		}
		return nil
	default:
		return errors.New("scheme must be http (loopback) or https")
	}
}

var commitRX = regexp.MustCompile(`^[0-9a-f]{40}$`)
var profileSourceRX = regexp.MustCompile(`^profile:[a-z0-9][a-z0-9-]{0,47}@[1-9][0-9]{0,8}$`)

// FieldLimit is the compatibility default, not a fixed runtime cap. Coraza
// counts URL and body arguments separately. 200004/200005 enforce only when
// the selected policy is block_notify (or the legacy adapter is used).
const (
	FieldLimit         = 1000
	FieldLimitRuleURL  = 200004
	FieldLimitRuleBody = 200005
)

// IsFieldLimitRule reports whether id is one of the two field limit rules.
func IsFieldLimitRule(id int) bool { return id == FieldLimitRuleURL || id == FieldLimitRuleBody }

func (e Exception) validate() error {
	if strings.Contains(e.Argument, "*") && (e.AllRules || !fieldscope.Canonical(e.Argument)) {
		return errors.New("invalid field placeholder scope")
	}
	if e.PathSyntax != 0 && e.PathSyntax != 2 {
		return errors.New("unknown exception path syntax")
	}
	// Preserve legacy local exceptions; shareable profiles enforce their own stricter scope.
	if e.Protocol != "" && strings.HasSuffix(e.Path, "*") {
		return errors.New("field-less protocol exceptions cannot use a terminal prefix")
	}
	if (e.Protocol != "" || e.MediaType != "") && (e.AllRules || e.Method == "" || !profiles.ValidPath(e.Path) || !protocolscope.Valid(e.RuleID, e.Argument, e.Protocol, e.MediaType)) {
		return errors.New("invalid safe protocol variant")
	}
	if e.Source != "" && !profileSourceRX.MatchString(e.Source) {
		return errors.New("invalid exception source")
	}

	switch {
	case e.ID == "" || len(e.ID) > 64:
		return errors.New("id required")
	case e.AllRules && (e.RuleID != 0 || e.Argument == "" || strings.Contains(e.Path, "*") || (e.Method != "POST" && e.Method != "PUT" && e.Method != "PATCH")):
		return errors.New("a field without inspection needs rule_id 0, a named field, one exact path and POST, PUT or PATCH")
	case !e.AllRules && (e.RuleID < 1 || e.RuleID > 99999999):
		return errors.New("rule_id must be a positive CRS/Coraza rule id")
	case IsFieldLimitRule(e.RuleID) && e.Argument != "":
		return errors.New("rules 200004 and 200005 count the fields of the whole request: leave the parameter empty")
	case !ValidKey(e.Host):
		return errors.New("host must be an exact lowercase host or route id (global exceptions are not allowed)")
	case e.Method != "" && (e.Method != strings.ToUpper(e.Method) || strings.ContainsAny(e.Method, " \t/") || len(e.Method) > 16):
		return errors.New("method must be empty (any) or an uppercase HTTP method")
	case !pathscope.Valid(e.Path):
		return errors.New("path must start with /; use * for one segment or a final prefix")
	case len(e.Argument) > 256 || strings.ContainsAny(e.Argument, "\r\n"):
		return errors.New("argument name too long or multi-line")
	case len(strings.TrimSpace(e.Reason)) < 3 || len(e.Reason) > 500:
		return errors.New("reason required (3-500 characters)")
	case e.CreatedAt.IsZero():
		return errors.New("created_at required")
	case e.NoExpiry && !e.ExpiresAt.IsZero():
		return errors.New("an exception without expiry must not carry expires_at")
	case !e.NoExpiry && e.ExpiresAt.IsZero():
		return errors.New("expires_at required (or no_expiry for an exception that never expires)")
	case !e.NoExpiry && !e.ExpiresAt.After(e.CreatedAt):
		return errors.New("expires_at must be after created_at")
	case e.ExpiresAt.Year() > 9999:
		return errors.New("expires_at out of range")
	}
	return nil
}

// Clone returns a deep copy.
func (c Config) Clone() Config {
	d := c
	d.Alerts = c.Alerts.Clone()
	d.InvertFailureHosts = append([]string{}, c.InvertFailureHosts...)
	d.Hosts = make(map[string]HostOverride, len(c.Hosts))
	for k, v := range c.Hosts {
		if v.Methods != nil {
			v.Methods = append([]string{}, v.Methods...)
		}
		v.Profiles = append([]AppliedProfile(nil), v.Profiles...)
		for i := range v.Profiles {
			v.Profiles[i].ExceptionIDs = append([]string(nil), v.Profiles[i].ExceptionIDs...)
		}
		v.DismissedProfiles = append([]string(nil), v.DismissedProfiles...)
		d.Hosts[k] = v
	}
	d.Exceptions = append([]Exception{}, c.Exceptions...)
	d.PathBudgets = append([]PathBudget{}, c.PathBudgets...)
	return d
}

// RoutedHost is the name Zoraxy routes a request by: its Host in lower case,
// up to the first colon, whatever follows it. Nothing else is tidied up, not
// even a space or a dot at the end: a client could otherwise pick the settings
// of a host its request does not go to. Only an IPv6 address in brackets, which
// Zoraxy never routes to a host of its own, is kept as a name.
func RoutedHost(host string) string {
	host = strings.ToLower(host)
	name, _, _ := strings.Cut(host, ":")
	if name == host || host[0] != '[' {
		return name
	}
	address, _, err := net.SplitHostPort(host)
	if err != nil {
		address = strings.TrimSuffix(host[1:], "]")
	}
	if a, err := netip.ParseAddr(address); err != nil || !a.Is6() {
		return name
	}
	return address
}

// CanonicalHost is RoutedHost for a stored or typed name. There an IPv6
// address may come without brackets; the Host of a request must not be read
// that way (db::1 goes to the host db).
func CanonicalHost(name string) string {
	if strings.Contains(name, ":") {
		if _, err := netip.ParseAddr(name); err == nil {
			return strings.ToLower(name)
		}
	}
	return RoutedHost(name)
}

// lookupKey returns the hosts-map key applying to a request: the route id
// when configured, otherwise the canonical host.
// lookupKey picks the settings for a request: the host's own, else those
// of its Zoraxy route (an alias shares its route's app), else the default.
func (c Config) lookupKey(host, routeID string) (string, bool) {
	h := CanonicalHost(host)
	if _, ok := c.Hosts[h]; ok {
		return h, true
	}
	if r := strings.ToLower(routeID); r != "" {
		if _, ok := c.Hosts[r]; ok {
			return r, true
		}
	}
	return h, false
}

func (c Config) inverted(host, routeID string) bool {
	r, h := strings.ToLower(routeID), CanonicalHost(host)
	for _, k := range c.InvertFailureHosts {
		if (r != "" && k == r) || k == h {
			return true
		}
	}
	return false
}

// AllowsMethod reports whether method is allowed on the host: CRS default
// or one of the host's extra methods.
func (e Effective) AllowsMethod(method string) bool {
	if IsCRSMethod(method) {
		return true
	}
	for _, m := range e.Methods {
		if m == method {
			return true
		}
	}
	return false
}

// Effective resolves the policy for one request.
func (c Config) Effective(host, routeID string) Effective {
	key, ok := c.lookupKey(host, routeID)
	e := Effective{Key: key, Mode: c.Mode, MaxBodyKB: c.MaxBodyKB, MaxFields: c.MaxFields, FieldOverflow: c.FieldOverflow, URLFieldOverflow: c.URLFieldOverflow, StructuredOversize: c.StructuredOversize, UploadOversize: c.UploadOversize, BodyTimeoutMS: c.BodyTimeoutMS, ParanoiaLevel: c.Coraza.ParanoiaLevel, RejectOversize: c.RejectOversize}
	if ok {
		h := c.Hosts[key]
		if h.URLFieldOverflow != "" {
			e.URLFieldOverflow = h.URLFieldOverflow
		}
		if h.StructuredOversize != "" {
			e.StructuredOversize = h.StructuredOversize
		}
		if h.UploadOversize != "" {
			e.UploadOversize = h.UploadOversize
		}
		if h.MaxFields != 0 {
			e.MaxFields = h.MaxFields
		}
		if h.FieldOverflow != "" {
			e.FieldOverflow = h.FieldOverflow
		}
		if h.Mode != ModeInherit && h.Mode != "" {
			e.Mode = h.Mode
		}
		if h.MaxBodyKB != 0 {
			e.MaxBodyKB = h.MaxBodyKB
		}
		if h.BodyTimeoutMS != 0 {
			e.BodyTimeoutMS = h.BodyTimeoutMS
		}
		if h.ParanoiaLevel != 0 {
			e.ParanoiaLevel = h.ParanoiaLevel
		}
		// Method grants (including those a service profile adds) belong to
		// the explicitly configured hostname, not every alias of its route.
		if key == CanonicalHost(host) {
			e.Methods = h.Methods
		}
	}
	e.URLMaxFields = e.MaxFields
	// Empty new keys in hand-built configs preserve the old policy, not fresh defaults.
	if e.URLFieldOverflow == "" {
		e.URLFieldOverflow = legacyURLAction(e.FieldOverflow)
	}
	if e.StructuredOversize == "" {
		e.StructuredOversize = OversizeLegacy
	}
	if e.UploadOversize == "" {
		e.UploadOversize = OversizeLegacy
	}
	e.FailClosed = c.FailClosed != c.inverted(host, routeID)
	return e
}

// BlocksAnywhere: requests to at least one host are blocked.
func (c Config) BlocksAnywhere() bool {
	for _, h := range c.Hosts {
		if h.Mode == ModeBlock {
			return true
		}
	}
	return c.Mode == ModeBlock
}

// ParanoiaLevels lists the distinct paranoia levels referenced by the config,
// i.e. the engines that must be precompiled.
func (c Config) ParanoiaLevels() []int {
	set := map[int]bool{c.Coraza.ParanoiaLevel: true}
	for _, h := range c.Hosts {
		if h.ParanoiaLevel != 0 {
			set[h.ParanoiaLevel] = true
		}
	}
	out := make([]int, 0, len(set))
	for pl := range set {
		out = append(out, pl)
	}
	sort.Ints(out)
	return out
}

// Expired reports whether the expiry date has passed (never without one).
func (e Exception) Expired(now time.Time) bool { return !e.NoExpiry && !now.Before(e.ExpiresAt) }

// InForce reports whether the exception still switches its rule off at now:
// always before its expiry date, afterwards only with ExpiredKeep. An entry
// with neither or both of a date and NoExpiry (Validate refuses these) is
// never in force.
func (c *Config) InForce(e Exception, now time.Time) bool {
	if e.NoExpiry != e.ExpiresAt.IsZero() {
		return false
	}
	return !e.Expired(now) || c.ExpiredExceptions == ExpiredKeep
}

// MatchesScope reports whether a request is in the exception's scope. Host
// scope is the exact route id or canonical host; path is exact unless it
// ends in "*".
func (e Exception) MatchesScope(host, routeID, method, path string) bool {
	if e.PathSyntax != 2 && strings.Contains(strings.TrimSuffix(e.Path, "*"), "*") {
		return false
	}
	// Profile exceptions were reviewed for one exact host; they never extend
	// to other names of the same route.
	if (e.ExactHost || e.Source != "") && e.Host != CanonicalHost(host) {
		return false
	}
	if e.Host != strings.ToLower(routeID) && e.Host != CanonicalHost(host) {
		return false
	}
	if e.Method != "" && e.Method != method {
		return false
	}
	return e.Path == "" || pathscope.Match(e.Path, path)
}
