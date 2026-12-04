package service

import (
	"sort"
	"strings"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/limitstats"
	"zoraxy-waf-plugin/internal/wire"
)

// Measured on a 4-core Intel N100, CRS PL1; upper rounded p95/field, not a deadline promise.
const InspectionMSPerField = 0.477

func stampLimits(ev *events.Event, e config.Effective, in limitInput, oversize string) {
	ev.UploadConfirmed = in.UploadConfirmed
	ev.WaitMS, ev.InspectMS, ev.TimeoutMS = in.WaitMS, in.InspectMS, e.BodyTimeoutMS
	ev.FieldLimit = e.MaxFields
	ev.FieldOverflow = e.FieldOverflow
	ev.URLFieldLimit = e.URLMaxFields
	ev.URLFieldOverflow = e.URLFieldOverflow
	ev.StructuredOversize, ev.UploadOversize = e.StructuredOversize, e.UploadOversize
	ev.RejectOversize = e.RejectOversize
	ev.BodyLimitBytes = e.MaxBodyKB * 1024
	ev.OversizeAction = oversize
	if oversize == "legacy" || oversize == "" {
		ev.OversizeAction = "prefix"
		if e.RejectOversize {
			ev.OversizeAction = "reject"
		}
	}
	ev.URLFields = in.URLFields
	ev.BodyFields = in.BodyFields
	ev.ObservedBodyBytes = in.BodyBytes
	ev.ContentClass = in.ContentClass
	ev.CountsIncomplete = in.Incomplete
	ev.PathBudgetID = e.PathBudgetID
}

func (s *Service) observeLimitInput(e config.Effective, p wire.InspectPayload, in limitInput, action string) (bool, int) {
	host := config.CanonicalHost(p.Host)
	path, _, _ := strings.Cut(p.RequestURI, "?")
	previous, exists := s.limits.Observe(host, p.Method, path, in.URLFields, in.BodyFields, in.BodyBytes, in.ContentClass, s.opts.Now())
	if !exists || previous.Samples < 20 {
		return false, 0
	}
	if in.URLFields > e.URLMaxFields && previous.URLFields <= e.URLMaxFields/2 {
		return true, previous.URLFields
	}
	if in.BodyFieldCapped && in.BodyFields > e.MaxFields && previous.BodyFields <= e.MaxFields/2 {
		return true, previous.BodyFields
	}
	return false, 0
}

func limitFindingResolved(c config.Config, host string, f *learning.Finding, now time.Time) bool {
	e := c.EffectiveRequest(host, "", f.Method, f.Example, now)
	if e.PathBudgetID != "" && strings.Contains(f.Path, "{id}") {
		for _, p := range c.PathBudgets {
			if p.ID == e.PathBudgetID && p.Path != f.Path {
				return false
			}
		}
	}
	if f.LimitKind == "fields" {
		return (f.MaxURLFields <= e.URLMaxFields || e.URLFieldOverflow == "prefix") && (f.MaxBodyFields <= e.MaxFields || e.FieldOverflow == config.FieldOverflowPrefix)
	}
	if !f.CountsIncomplete && f.MaxBodyBytes <= e.MaxBodyKB*1024 {
		return true
	}
	switch f.ContentClass {
	case "structured":
		return e.StructuredOversize == "prefix"
	case "upload":
		return e.UploadOversize == "prefix"
	default:
		return e.StructuredOversize == "prefix" && e.UploadOversize == "prefix"
	}
}

type recommendedPath struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Count  uint64 `json:"count"`
}
type limitRecommendation struct {
	Host          string            `json:"host"`
	OverflowCount uint64            `json:"overflow_count"`
	OversizeCount uint64            `json:"oversize_count"`
	Paths         []recommendedPath `json:"paths"`
	Since         time.Time         `json:"since"`
	Complete      bool              `json:"complete"`
	Changes       []string          `json:"changes"`
	OmittedPaths  uint64            `json:"omitted_paths"`
}

// LimitsView is read-only. Its retrospective evidence comes from retained
// events, which are size capped: absence is not proof of a quiet seven days.
func (s *Service) LimitsView(host string) map[string]any {
	c := s.Current()
	host = config.CanonicalHost(host)
	now := s.Now()
	since := now.Add(-7 * 24 * time.Hour)
	rec := limitRecommendation{Host: host, Since: since, Paths: []recommendedPath{}, Changes: []string{}, Complete: false}
	e := c.Effective(host, "")
	if e.URLFieldOverflow != "block" {
		rec.Changes = append(rec.Changes, "url_field_overflow: "+e.URLFieldOverflow+" → block")
	}
	if e.FieldOverflow != config.FieldOverflowBlock {
		rec.Changes = append(rec.Changes, "field_overflow: "+e.FieldOverflow+" → block_notify")
	}
	if e.StructuredOversize != "reject" {
		rec.Changes = append(rec.Changes, "structured_oversize: "+e.StructuredOversize+" → reject")
	}
	if e.UploadOversize != "reject" {
		rec.Changes = append(rec.Changes, "upload_oversize: "+e.UploadOversize+" → reject")
	}
	// The event store is bounded already; this projection also has a hard cap.
	paths := map[string]*recommendedPath{}
	ring := s.ev.List(events.Filter{})
	seen := map[string]bool{}
	for _, ev := range ring {
		seen[ev.ID] = false
	}
	proposed := c.Clone()
	h := proposed.Hosts[host]
	if h.Mode == "" {
		h.Mode = config.ModeInherit
	}
	h.URLFieldOverflow = "block"
	h.FieldOverflow = config.FieldOverflowBlock
	h.StructuredOversize = "reject"
	h.UploadOversize = "reject"
	proposed.Hosts[host] = h
	add := func(ev events.Event) {
		if ev.Host != host || ev.Time.Before(since) || ev.Time.After(now) || seen[ev.ID] {
			return
		}
		if _, ok := seen[ev.ID]; ok {
			seen[ev.ID] = true
		}
		field := ev.InspectionLimit == "fields" || ev.Partial == events.PartialFields
		body := ev.InspectionLimit == "body" || ev.Partial == events.PartialBody || ev.Partial == events.PartialUpload
		if !field && !body {
			return
		}
		if field {
			rec.OverflowCount++
		}
		if body {
			rec.OversizeCount++
		}
		// Prospective enforcement honours explicit path relaxations and exceptions.
		pe := proposed.EffectiveRequest(host, "", ev.Method, ev.Path, now)
		// Complete captured input can prove a newer byte budget now fits.
		// A truncated or legacy record only supports a possible-impact row.
		oversizeObserved := ev.CountsIncomplete || ev.ObservedBodyBytes == 0 || ev.ObservedBodyBytes > pe.MaxBodyKB*1024
		would := body && oversizeObserved && (pe.StructuredOversize == "reject" && ev.ContentClass != "upload" || pe.UploadOversize == "reject" && ev.ContentClass == "upload")
		if field {
			urlReject, bodyReject := pe.URLFieldOverflow == "block", pe.FieldOverflow == config.FieldOverflowBlock
			for _, ex := range proposed.Exceptions {
				if !proposed.InForce(ex, now) || ex.Argument != "" || !ex.MatchesScope(host, ev.RouteID, ev.Method, ev.Path) {
					continue
				}
				if ex.RuleID == config.FieldLimitRuleURL {
					urlReject, bodyReject = false, false
				}
				if ex.RuleID == config.FieldLimitRuleBody {
					bodyReject = false
				}
			}
			would = would || ev.URLFields > pe.URLMaxFields && urlReject || ev.BodyFields > pe.MaxFields && bodyReject
			// Older events lack counts; these paths are possible impacts,
			// never proof of a fully replayed seven-day decision history.
			if ev.URLFields == 0 && ev.BodyFields == 0 {
				would = would || urlReject || bodyReject
			}
		}
		if !would {
			return
		}
		path := limitstats.Normalise(ev.Path)
		if path == "" {
			rec.OmittedPaths++
			return
		}
		key := ev.Method + " " + path
		if row := paths[key]; row != nil {
			row.Count++
			return
		}
		if len(paths) >= 200 {
			rec.OmittedPaths++
			return
		}
		paths[key] = &recommendedPath{Method: ev.Method, Path: path, Count: 1}
	}
	// Deduplication stores at most the ring's configured 10000 IDs, not one
	// entry per attacker-controlled historical path or event.
	events.ReadStored(s.opts.DataDir, c.Events.MaxFiles, add)
	for _, ev := range ring {
		add(ev)
	}
	for _, row := range paths {
		rec.Paths = append(rec.Paths, *row)
	}
	sort.Slice(rec.Paths, func(i, j int) bool {
		return rec.Paths[i].Method+rec.Paths[i].Path < rec.Paths[j].Method+rec.Paths[j].Path
	})
	return map[string]any{"observations": s.limits.Snapshot(), "observations_since": s.limitsSince, "recommended": rec, "calibration": map[string]any{"ms_per_field": InspectionMSPerField, "machine": "a 4-core Intel N100", "estimated": true}, "config_revision": c.Revision}
}
