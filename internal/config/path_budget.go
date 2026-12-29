package config

import (
	"fmt"
	"net"
	"strings"
	"time"

	"zoraxy-waf-plugin/internal/limitstats"
)

const MaxPathBudgets = 1000

// PathBudget is an explicitly approved exact-host request budget. Numeric
// limits inherit at zero. Actions inherit at empty. Native Coraza currently
// requires equal effective URL/body caps; validation refuses unequal values.
type PathBudget struct {
	ID                 string    `json:"id"`
	Host               string    `json:"host"`
	Method             string    `json:"method"`
	Path               string    `json:"path"`
	URLMaxFields       int       `json:"url_max_fields"`
	BodyMaxFields      int       `json:"body_max_fields"`
	URLFieldOverflow   string    `json:"url_field_overflow,omitempty"`
	FieldOverflow      string    `json:"field_overflow,omitempty"`
	StructuredOversize string    `json:"structured_oversize,omitempty"`
	UploadOversize     string    `json:"upload_oversize,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	ExpiresAt          time.Time `json:"expires_at,omitzero"`
	NoExpiry           bool      `json:"no_expiry,omitempty"`
}

func (p PathBudget) loosens() bool {
	return p.URLFieldOverflow == URLFieldOverflowPrefix || p.FieldOverflow == FieldOverflowPrefix || p.StructuredOversize == OversizePrefix || p.UploadOversize == OversizePrefix
}

// Expiry is the review date, with the same one-year offer as exceptions.
// Old count-only settings keep their unlimited lifetime unless explicitly dated.
func (p PathBudget) Expiry() time.Time {
	if p.NoExpiry || !p.loosens() && p.ExpiresAt.IsZero() {
		return time.Time{}
	}
	if !p.ExpiresAt.IsZero() {
		return p.ExpiresAt
	}
	return p.CreatedAt.Add(DefaultExceptionLife)
}
func (p PathBudget) Expired(now time.Time) bool {
	date := p.Expiry()
	return !date.IsZero() && !now.Before(date)
}
func (c Config) PathBudgetInForce(p PathBudget, now time.Time) bool {
	if p.CreatedAt.IsZero() || p.NoExpiry && !p.ExpiresAt.IsZero() {
		return false
	}
	return !p.Expired(now) || c.ExpiredExceptions == ExpiredKeep
}
func (c *Config) defaultPathBudgetExpiries() {
	if c.PathBudgets == nil {
		c.PathBudgets = []PathBudget{}
	}
	for i := range c.PathBudgets {
		p := &c.PathBudgets[i]
		if p.loosens() && !p.NoExpiry && p.ExpiresAt.IsZero() && !p.CreatedAt.IsZero() {
			p.ExpiresAt = p.CreatedAt.Add(DefaultExceptionLife)
		}
	}
}

func validBudgetHost(host string) bool {
	if !ValidKey(host) || host == "/" || strings.ContainsRune(host, '*') || CanonicalHost(host) != host {
		return false
	}
	// IPv6 literal is valid, but route-like identities with a colon or port are not.
	return !strings.ContainsRune(host, ':') || net.ParseIP(host) != nil
}

func (c Config) validatePathBudgets() error {
	if len(c.PathBudgets) > MaxPathBudgets {
		return fmt.Errorf("at most %d path_budgets", MaxPathBudgets)
	}
	ids := map[string]bool{}
	for i, p := range c.PathBudgets {
		if p.ID == "" || len(p.ID) > 64 || strings.TrimSpace(p.ID) != p.ID || strings.ContainsAny(p.ID, "\r\n\t") || ids[p.ID] {
			return fmt.Errorf("path_budgets: missing, duplicate or invalid id")
		}
		ids[p.ID] = true
		if !validBudgetHost(p.Host) || !limitstats.ValidMethod(p.Method) || !limitstats.ValidPattern(p.Path) {
			return fmt.Errorf("path budget %q requires an exact canonical host, uppercase method and exact/{id} path", p.ID)
		}
		// Whatever passes unchecked in app data or beyond the field limit could
		// hide an attack: a setting for any name covers uploads only.
		if strings.Contains(p.Path, limitstats.AnyName) && (p.StructuredOversize != "" || p.URLMaxFields != 0 || p.BodyMaxFields != 0 || p.URLFieldOverflow != "" || p.FieldOverflow != "") {
			return fmt.Errorf("address %q: a setting for any name in one place can only allow large uploads. Use exact addresses for the rest.", ReadablePath(p.Path))
		}
		if err := validateFieldPolicy(p.BodyMaxFields, p.FieldOverflow, true); err != nil {
			return fmt.Errorf("path budget %q: %w", p.ID, err)
		}
		if p.URLMaxFields < 0 || p.URLMaxFields > MaxFieldsLimit {
			return fmt.Errorf("path budget %q: url_max_fields must be 0-%d", p.ID, MaxFieldsLimit)
		}
		if err := validateLimitActions(p.URLFieldOverflow, "", ""); err != nil {
			return fmt.Errorf("path budget %q: %w", p.ID, err)
		}
		for _, action := range []string{p.StructuredOversize, p.UploadOversize} {
			if action != "" && action != OversizeReject && action != OversizePrefix {
				return fmt.Errorf("address %q: choose reject or prefix for large requests", p.Path)
			}
		}
		if !p.ExpiresAt.IsZero() && !p.ExpiresAt.After(p.CreatedAt) {
			return fmt.Errorf("Choose a review date after the setting was created.")
		}
		if p.CreatedAt.IsZero() || p.CreatedAt.Year() < 1 || p.CreatedAt.Year() > 9999 || p.NoExpiry && !p.ExpiresAt.IsZero() || p.ExpiresAt.Year() > 9999 {
			return fmt.Errorf("path budget %q: invalid created_at/expiry", p.ID)
		}
		if !p.loosens() && !p.ExpiresAt.IsZero() && p.BodyMaxFields == 0 && p.URLMaxFields == 0 {
			return fmt.Errorf("path budget %q: no raised field limit to review", p.ID)
		}
		if date := p.Expiry(); !date.IsZero() && date.Year() > 9999 {
			return fmt.Errorf("path budget %q: default expiry out of range", p.ID)
		}
		for _, base := range c.pathFieldBases(p.Host) {
			body, url := base.MaxFields, base.MaxFields
			if p.BodyMaxFields != 0 {
				body = p.BodyMaxFields
			}
			if p.URLMaxFields != 0 {
				url = p.URLMaxFields
			}
			if body != url {
				return fmt.Errorf("Edit the address setting: URL and body field limits must be equal (%s %s).", p.Method, ReadablePath(p.Path))
			}
		}
		for _, other := range c.PathBudgets[:i] {
			if p.Host == other.Host && p.Method == other.Method && pathSpecificity(p.Path) == pathSpecificity(other.Path) && pathsOverlap(p.Path, other.Path) {
				return fmt.Errorf("address settings for %s %s overlap. Edit the existing setting or choose a more specific address.", p.Method, ReadablePath(p.Path))
			}
		}
	}
	return nil
}

// ReadablePath shows an address pattern in words.
func ReadablePath(p string) string {
	return strings.NewReplacer("{id}", "(any ID)", limitstats.AnyName, "(any name)").Replace(p)
}

// More literal segments win; an ID is more specific than any name.
func pathSpecificity(path string) int {
	return -strings.Count(path, "{id}") - limitstats.MaxPathLength*strings.Count(path, limitstats.AnyName)
}

// pathsOverlap: some request path could match both patterns.
func pathsOverlap(a, b string) bool {
	x, y := strings.Split(a, "/"), strings.Split(b, "/")
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if !limitstats.Covers("/"+x[i], "/"+y[i]) && !limitstats.Covers("/"+y[i], "/"+x[i]) {
			return false
		}
	}
	return true
}

// pathFieldBases includes route fallback variants for a host without its own
// override. A path never matches a route alias, but the base policy may come
// from the request's route. Bound all possible referenced variants at save time.
func (c Config) pathFieldBases(host string) []FieldConfiguration {
	if h, ok := c.Hosts[host]; ok {
		return []FieldConfiguration{c.hostFieldConfiguration(h)}
	}
	out := []FieldConfiguration{{ParanoiaLevel: c.Coraza.ParanoiaLevel, MaxFields: c.MaxFields}}
	for _, h := range c.Hosts {
		out = append(out, c.hostFieldConfiguration(h))
	}
	return out
}
func (c Config) hostFieldConfiguration(h HostOverride) FieldConfiguration {
	pl, n := h.ParanoiaLevel, h.MaxFields
	if pl == 0 {
		pl = c.Coraza.ParanoiaLevel
	}
	if n == 0 {
		n = c.MaxFields
	}
	return FieldConfiguration{ParanoiaLevel: pl, MaxFields: n}
}

// EffectiveRequest composes global -> host/route -> exact-host path. More
// literal segments win. Validation rejects equal-specificity overlaps. Matching
// a path applies one complete entry; it never merges two path approvals. Only
// the large uploads of an {any} entry also reach an address with other
// settings of its own: such an entry says nothing else, and it ends by itself.
func (c Config) EffectiveRequest(host, route, method, path string, now time.Time) Effective {
	e := c.Effective(host, route)
	var chosen *PathBudget
	var wide *PathBudget // the closest {any} entry
	for i := range c.PathBudgets {
		p := &c.PathBudgets[i]
		if p.Host != CanonicalHost(host) || p.Method != method || !c.PathBudgetInForce(*p, now) || !limitstats.Match(p.Path, path) {
			continue
		}
		if strings.Contains(p.Path, limitstats.AnyName) {
			if wide == nil || pathSpecificity(p.Path) > pathSpecificity(wide.Path) {
				wide = p
			}
		}
		if chosen == nil || pathSpecificity(p.Path) > pathSpecificity(chosen.Path) {
			chosen = p
		}
	}
	if chosen == nil {
		return e
	}
	p := chosen
	e.PathBudgetID = p.ID
	if p.URLMaxFields != 0 {
		e.URLMaxFields = p.URLMaxFields
	}
	if p.BodyMaxFields != 0 {
		e.MaxFields = p.BodyMaxFields
	}
	if p.URLFieldOverflow != "" {
		e.URLFieldOverflow = p.URLFieldOverflow
	}
	if p.FieldOverflow != "" {
		e.FieldOverflow = p.FieldOverflow
	}
	if p.StructuredOversize != "" {
		e.StructuredOversize = p.StructuredOversize
	}
	if p.UploadOversize != "" {
		e.UploadOversize = p.UploadOversize
	} else if wide != nil && wide.UploadOversize != "" {
		e.UploadOversize = wide.UploadOversize
	}
	return e
}
