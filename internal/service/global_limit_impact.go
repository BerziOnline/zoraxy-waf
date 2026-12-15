package service

import (
	"sort"
	"strings"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/limitstats"
)

type ImpactAddress struct {
	N                int  `json:"n,omitempty"`
	UploadDays       int  `json:"upload_days,omitempty"`
	ProfileMatch     bool `json:"profile_match,omitempty"`
	StrictUpload     bool `json:"previously_strict_upload,omitempty"`
	StrictStructured bool `json:"previously_strict_structured,omitempty"`
	uploadDates      map[string]bool
	fieldCeiling     int
	Trusted          bool `json:"trusted"`
	Days             int  `json:"days"`
	dates            map[string]bool
	Host             string `json:"host"`
	Method           string `json:"method"`
	Path             string `json:"path"`
	Count            int    `json:"count"`
	Fields           int    `json:"fields,omitempty"`
	Upload           bool   `json:"upload,omitempty"`
	Structured       bool   `json:"structured,omitempty"`
	Learning         bool   `json:"learning,omitempty"`
}

// GlobalLimitImpact reads the kept events once for all hosts. Compare the old and
// proposed effective policies; route and address overrides still win in both.
func (s *Service) GlobalLimitImpact(before, after config.Config) map[string]any {
	if s.opts.BeforeLimitPreview != nil {
		s.opts.BeforeLimitPreview()
	}
	eventsKept, omitted := s.ev.NewestSizeAndFieldEvents(5000)
	now := s.Now()
	data := impactFromNewest(before, after, eventsKept, omitted, now)
	budgets := s.FieldBudgetsForEvents(eventsKept)
	rows := data["addresses"].([]ImpactAddress)
	for i, r := range rows {
		b := budgets[BudgetKey{r.Host, r.Method, r.Path}]
		if !b.MaxCut && b.ByteLimit == 0 {
			rows[i].N = min(b.N, r.fieldCeiling)
		}
	}
	return data
}

// These observations explain why an address needs no change. They never enter the write choices.
type unchangedLimit struct {
	Host    string `json:"host"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Kind    string `json:"kind"`
	Fields  int    `json:"fields,omitempty"`
	AtLimit bool   `json:"at_limit,omitempty"`
}

func impactFromNewest(before, after config.Config, eventsKept []events.Event, omitted int, now time.Time) map[string]any {
	type routeAddress struct{ host, route, method, path string }
	type policies struct {
		a, b config.Effective
		u, f bool
	}
	memo := map[routeAddress]policies{}
	rows := map[BudgetKey]*ImpactAddress{}
	type observation struct {
		key  BudgetKey
		kind string
	}
	unchanged := map[observation]unchangedLimit{}
	seenCounts := map[observation]int{}
	undisplayed := 0
	record := func(key BudgetKey, kind string, n int, atLimit bool) {
		k := observation{key, kind}
		v := unchanged[k]
		unchanged[k] = unchangedLimit{key.Host, key.Method, key.Path, kind, max(v.Fields, n), v.AtLimit || atLimit}
		seenCounts[k]++
	}
	for _, ev := range eventsKept {
		if !limitstats.ValidHost(ev.Host) || !limitstats.ValidPath(ev.Path) || ev.Method == "" {
			continue
		}
		k := ev.LimitKind()
		if k != "fields" && k != "body" {
			continue
		}
		address := routeAddress{ev.Host, ev.RouteID, ev.Method, ev.Path}
		p, ok := memo[address]
		if !ok {
			p.a = before.EffectiveRequest(ev.Host, ev.RouteID, ev.Method, ev.Path, now)
			p.b = after.EffectiveRequest(ev.Host, ev.RouteID, ev.Method, ev.Path, now)
			p.u, p.f = nonExemptFields(after, ev, now, true, true)
			memo[address] = p
		}
		a, b := p.a, p.b
		if b.Mode == config.ModeOff {
			continue
		}
		var fields int
		var upload, structured bool
		newlyEnforced := a.Mode == config.ModeOff || a.Mode != config.ModeBlock && b.Mode == config.ModeBlock
		if k == "fields" {
			u := p.u && b.URLFieldOverflow == "block" && ev.URLFields > b.URLMaxFields && (newlyEnforced || a.URLFieldOverflow != "block" || ev.URLFields <= a.URLMaxFields)
			f := p.f && b.FieldOverflow == config.FieldOverflowBlock && ev.BodyFields > b.MaxFields && (newlyEnforced || a.FieldOverflow != config.FieldOverflowBlock || ev.BodyFields <= a.MaxFields)
			if u || f {
				fields = max(ev.URLFields, ev.BodyFields)
			} else if n := max(ev.URLFields, ev.BodyFields); n > 0 && !ev.CountsIncomplete && ev.URLFields <= b.URLMaxFields && ev.BodyFields <= b.MaxFields {
				record(BudgetEventKey(ev), "fields", n, ev.URLFields == b.URLMaxFields || ev.BodyFields == b.MaxFields)
			}
		} else {
			large := ev.ObservedBodyBytes > b.MaxBodyKB*1024 || (ev.BodyCut || ev.CountsIncomplete) && ev.BodyLimitBytes >= b.MaxBodyKB*1024
			if !large {
				continue
			}
			rejects := func(action string, legacy bool) bool { return action == "reject" || action == "legacy" && legacy }
			wasLarge := ev.ObservedBodyBytes > a.MaxBodyKB*1024 || (ev.BodyCut || ev.CountsIncomplete) && ev.BodyLimitBytes >= a.MaxBodyKB*1024
			if wasLarge && !newlyEnforced && ((ev.ContentClass == "upload" && rejects(a.UploadOversize, a.RejectOversize) && rejects(b.UploadOversize, b.RejectOversize)) || (ev.ContentClass == "structured" && rejects(a.StructuredOversize, a.RejectOversize) && rejects(b.StructuredOversize, b.RejectOversize))) {
				record(BudgetEventKey(ev), ev.ContentClass, 0, false)
			}
			upload = ev.ContentClass == "upload" && rejects(b.UploadOversize, b.RejectOversize) && (newlyEnforced || !wasLarge || !rejects(a.UploadOversize, a.RejectOversize))
			structured = ev.ContentClass == "structured" && rejects(b.StructuredOversize, b.RejectOversize) && (newlyEnforced || !wasLarge || !rejects(a.StructuredOversize, a.RejectOversize))
		}
		if fields == 0 && !upload && !structured {
			continue
		}
		key := BudgetEventKey(ev)
		r := rows[key]
		if r == nil {
			if len(rows) >= 200 {
				undisplayed++
				continue
			}
			r = &ImpactAddress{Host: key.Host, Method: key.Method, Path: key.Path, Learning: b.Mode != config.ModeBlock}
			rows[key] = r
		}
		if r.Count == 0 {
			r.fieldCeiling = config.MaxFieldsLimit
			for _, ex := range before.Exceptions {
				if strings.HasPrefix(ex.Source, "profile:") && ex.Path != "" && ex.Path != "/*" && before.InForce(ex, now) && ex.MatchesScope(ev.Host, ev.RouteID, ev.Method, ev.Path) {
					r.ProfileMatch = true
					break
				}
			}
			r.Trusted = true
			r.dates = map[string]bool{}
			r.uploadDates = map[string]bool{}
		}
		r.Trusted = r.Trusted && learning.VerifiedLocalEvent(ev)
		// A raised shared URL/body count must never exceed either previous hard stop.
		if a.FieldOverflow == config.FieldOverflowBlock {
			r.fieldCeiling = min(r.fieldCeiling, a.MaxFields)
		}
		if a.URLFieldOverflow == config.URLFieldOverflowBlock {
			r.fieldCeiling = min(r.fieldCeiling, a.URLMaxFields)
		}
		r.StrictUpload = r.StrictUpload || a.UploadOversize == config.OversizeReject || a.UploadOversize == config.OversizeLegacy && a.RejectOversize
		r.StrictStructured = r.StrictStructured || a.StructuredOversize == config.OversizeReject || a.StructuredOversize == config.OversizeLegacy && a.RejectOversize
		if !ev.Time.IsZero() {
			r.dates[ev.Time.UTC().Format(time.DateOnly)] = true
			r.Days = len(r.dates)
			if upload {
				r.uploadDates[ev.Time.UTC().Format(time.DateOnly)] = true
				r.UploadDays = len(r.uploadDates)
			}
		}
		r.Count++
		r.Fields = max(r.Fields, fields)
		r.Upload = r.Upload || upload
		r.Structured = r.Structured || structured
	}
	info := []unchangedLimit{}
	for k, n := range unchanged {
		if r := rows[k.key]; r != nil {
			switch k.kind {
			case "upload":
				if r.Upload {
					r.StrictUpload = true
					continue
				}
			case "structured":
				if r.Structured {
					r.StrictStructured = true
					continue
				}
			case "fields":
				if r.Fields > 0 {
					continue
				}
			}
		}
		info = append(info, n)
	}
	mergeUploadPatterns(rows)
	sort.Slice(info, func(i, j int) bool {
		a, b := info[i], info[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		return a.Kind < b.Kind
	})
	// Informational rows must neither evict choices nor exceed the display bound.
	if room := 200 - len(rows); len(info) > room {
		for _, r := range info[room:] {
			undisplayed += seenCounts[observation{BudgetKey{r.Host, r.Method, r.Path}, r.Kind}]
		}
		info = info[:room]
	}
	out := make([]ImpactAddress, 0, len(rows))
	for _, r := range rows {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Method < b.Method
	})
	looser := []string{}
	strict := config.Default()
	for name, h := range before.Hosts {
		sizeLoose := func(value, defaultValue string) bool {
			return value != "" && value != defaultValue && !(value == config.OversizeLegacy && before.RejectOversize)
		}
		if sizeLoose(h.StructuredOversize, strict.StructuredOversize) || sizeLoose(h.UploadOversize, strict.UploadOversize) || h.FieldOverflow != "" && h.FieldOverflow != strict.FieldOverflow || h.URLFieldOverflow != "" && h.URLFieldOverflow != strict.URLFieldOverflow {
			looser = append(looser, name)
		}
	}
	sort.Strings(looser)
	var since, until any
	for _, e := range eventsKept {
		if !e.Time.IsZero() {
			if until == nil {
				until = e.Time
			}
			since = e.Time
		}
	}
	return map[string]any{"since": since, "until": until, "looser_hosts": looser, "addresses": out, "unchanged": info, "omitted_events": omitted, "checked_events": len(eventsKept), "undisplayed_events": undisplayed, "revision": before.Revision}
}

// mergeUploadPatterns joins upload-only addresses of one endpoint whose path
// carries IDs (team, board, album) into one {id} address: the same upload on
// another ID is the same thing to keep or block. App data and field counts stay
// exact; a pattern there would let more unchecked data through.
func mergeUploadPatterns(rows map[BudgetKey]*ImpactAddress) {
	keys := make([]BudgetKey, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Path < keys[j].Path })
	for _, k := range keys {
		r := rows[k]
		if !r.Upload || r.Structured || r.Fields > 0 {
			continue
		}
		pattern := limitstats.Normalise(k.Path)
		if pattern == "" || pattern == k.Path {
			continue
		}
		delete(rows, k)
		pk := BudgetKey{k.Host, k.Method, pattern}
		into := rows[pk]
		if into == nil {
			r.Path = pattern
			rows[pk] = r
			continue
		}
		into.Count += r.Count
		into.Trusted = into.Trusted && r.Trusted
		into.ProfileMatch = into.ProfileMatch || r.ProfileMatch
		into.StrictUpload = into.StrictUpload || r.StrictUpload
		into.StrictStructured = into.StrictStructured || r.StrictStructured
		into.Learning = into.Learning || r.Learning
		into.fieldCeiling = min(into.fieldCeiling, r.fieldCeiling)
		for d := range r.dates {
			into.dates[d] = true
		}
		for d := range r.uploadDates {
			into.uploadDates[d] = true
		}
		into.Days, into.UploadDays = len(into.dates), len(into.uploadDates)
	}
}

func nonExemptFields(c config.Config, ev events.Event, now time.Time, u, f bool) (bool, bool) {
	for _, ex := range c.Exceptions {
		if !c.InForce(ex, now) || ex.Argument != "" || !ex.MatchesScope(ev.Host, ev.RouteID, ev.Method, ev.Path) {
			continue
		}
		switch ex.RuleID {
		case config.FieldLimitRuleURL:
			u, f = false, false
		case config.FieldLimitRuleBody:
			f = false
		}
	}
	return u, f
}
