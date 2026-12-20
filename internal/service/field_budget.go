package service

import (
	"strings"
	"sync"
	"time"
	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/fieldbudget"
)

type FieldBudgetView struct {
	Checking     bool   `json:"checking"`
	Host         string `json:"host"`
	Method       string `json:"method"`
	Path         string `json:"path"`
	Revision     uint64 `json:"revision"`
	Existing     int    `json:"existing"`
	ExistingURL  int    `json:"existing_url"`
	ExistingBody int    `json:"existing_body"`
	fieldbudget.Suggestion
}
type BudgetKey struct{ Host, Method, Path string }

func BudgetEventKey(ev events.Event) BudgetKey {
	return BudgetKey{config.CanonicalHost(ev.Host), ev.Method, ev.Path}
}
func budgetEligible(ev events.Event) bool {
	return ev.ContentClass == "structured" && (ev.InspectionLimit == "fields" || ev.Partial == "fields") && !strings.ContainsAny(ev.Path, "{}")
}

type budgetEvidenceSnapshot struct {
	generation uint64
	evidence   map[BudgetKey]fieldbudget.Evidence
	eligible   map[string][]BudgetKey
}
type budgetEvidenceCache struct {
	mu       sync.Mutex
	snapshot *budgetEvidenceSnapshot
}

func observeBudget(e *fieldbudget.Evidence, ev events.Event) {
	cut := ev.BodyCut || ev.Partial == events.PartialBody || (ev.CountsIncomplete && ev.BodyLimitBytes > 0 && ev.ObservedBodyBytes >= ev.BodyLimitBytes)
	e.Observe(max(ev.BodyFields, ev.URLFields), cut, ev.BodyLimitBytes, ev.CountsIncomplete)
}

// Immutable per-generation evidence. The store detects external append,
// replacement and retention as well as ring additions. Suggestions are not
// cached: configuration, expiry and measured costs can change independently.
func (s *Service) budgetEvidenceSnapshot() *budgetEvidenceSnapshot {
	cache := &s.budgetCache
	cache.mu.Lock()
	defer cache.mu.Unlock()
	generation := s.ev.Generation()
	if cache.snapshot != nil && cache.snapshot.generation == generation {
		return cache.snapshot
	}
	rows, generation := s.ev.Snapshot()
	snapshot := &budgetEvidenceSnapshot{generation: generation, evidence: map[BudgetKey]fieldbudget.Evidence{}, eligible: map[string][]BudgetKey{}}
	seen := map[BudgetKey]bool{}
	for _, ev := range rows {
		k := BudgetEventKey(ev)
		e := snapshot.evidence[k]
		observeBudget(&e, ev)
		snapshot.evidence[k] = e
		if budgetEligible(ev) && !seen[k] {
			seen[k] = true
			snapshot.eligible[k.Host] = append(snapshot.eligible[k.Host], k)
		}
	}
	cache.snapshot = snapshot
	return snapshot
}
func budgetView(c config.Config, cost fieldbudget.Cost, now time.Time, k BudgetKey, evidence fieldbudget.Evidence) FieldBudgetView {
	e := c.EffectiveRequest(k.Host, "", k.Method, k.Path, now)
	return FieldBudgetView{Checking: c.Engine == "coraza" && e.Mode != config.ModeOff && !c.SetupRequired(), Host: k.Host, Method: k.Method, Path: k.Path, Revision: c.Revision, Existing: min(e.MaxFields, e.URLMaxFields), ExistingURL: e.URLMaxFields, ExistingBody: e.MaxFields, Suggestion: fieldbudget.Suggest(cost, e.BodyTimeoutMS, c.MaxFields, config.MaxFieldsLimit, evidence)}
}
func (s *Service) FieldBudget(host, method, path string) FieldBudgetView {
	k := BudgetKey{config.CanonicalHost(host), method, path}
	evidence := s.budgetEvidenceSnapshot().evidence[k]
	return budgetView(s.Current(), s.hist.FieldCost(), s.Now(), k, evidence)
}

// Only the tuples in these listed rows incur suggestion calculation.
func (s *Service) FieldBudgetsForEvents(rows []events.Event) map[BudgetKey]FieldBudgetView {
	keys := map[BudgetKey]events.Event{}
	for _, ev := range rows {
		if budgetEligible(ev) {
			keys[BudgetEventKey(ev)] = ev
		}
	}
	out := map[BudgetKey]FieldBudgetView{}
	if len(keys) == 0 {
		return out
	}
	snapshot := s.budgetEvidenceSnapshot()
	c, cost, now := s.Current(), s.hist.FieldCost(), s.Now()
	for k, ev := range keys {
		evidence, ok := snapshot.evidence[k]
		if !ok {
			observeBudget(&evidence, ev)
		}
		out[k] = budgetView(c, cost, now, k, evidence)
	}
	return out
}
func (s *Service) FieldBudgetViews(host string) []FieldBudgetView {
	return s.fieldBudgetViewsForHosts([]string{config.CanonicalHost(host)})
}
func (s *Service) FieldBudgetViewsForHosts(hosts []string) []FieldBudgetView {
	return s.fieldBudgetViewsForHosts(hosts)
}
func (s *Service) fieldBudgetViewsForHosts(hosts []string) []FieldBudgetView {
	out := []FieldBudgetView{}
	if len(hosts) == 0 {
		return out
	}
	snapshot := s.budgetEvidenceSnapshot()
	c, cost, now := s.Current(), s.hist.FieldCost(), s.Now()
	seen := map[string]bool{}
	appendHost := func(host string) {
		if seen[host] {
			return
		}
		seen[host] = true
		for _, k := range snapshot.eligible[host] {
			out = append(out, budgetView(c, cost, now, k, snapshot.evidence[k]))
		}
	}
	for _, host := range hosts {
		host = config.CanonicalHost(host)
		if host == "" {
			for h := range snapshot.eligible {
				appendHost(h)
			}
		} else {
			appendHost(host)
		}
	}
	return out
}
func (s *Service) fieldBudgetNotice(r alerts.LimitRow) string { return s.prepareFieldBudgetNotice()(r) }
func (s *Service) prepareFieldBudgetNotice() func(alerts.LimitRow) string {
	c, cost, now := s.Current(), s.hist.FieldCost(), s.Now()
	snapshot := s.budgetEvidenceSnapshot()
	return func(r alerts.LimitRow) string {
		if r.Reason != "fields" && r.Reason != "body_fields" && r.Reason != "url_fields" {
			return ""
		}
		path := r.ExactPath
		if path == "" {
			path = r.Path
		}
		k := BudgetKey{config.CanonicalHost(r.Host), r.Method, path}
		e := snapshot.evidence[k]
		// A queued notice can precede the stored event. Preserve its lower bound,
		// but do not call an unknown old count a complete-body observation.
		if r.BodyCut || r.CountsIncomplete {
			e.Observe(r.Counted, r.BodyCut, r.ByteLimit, true)
		} else if r.Counted > e.Max {
			e.Max = r.Counted
			e.MaxCut = false
		}
		return budgetView(c, cost, now, k, e).AlertNotice(r.Limit, r.BodyCut, !alerts.BrowserApp(r.UserAgent))
	}
}
