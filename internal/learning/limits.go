package learning

import (
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/limitstats"
)

// RecordLimit is deliberately separate from scanner classification. An admin
// must resolve a new-policy would-block gap even without login evidence. The
// pre-existing attack findings (and their keys) are not changed on upgrade.
func (s *Store) RecordLimit(host string, ev events.Event) {
	if ev.InspectionLimit != "fields" && ev.InspectionLimit != "body" {
		return
	}
	pattern := limitstats.Normalise(ev.Path)
	if pattern == "" {
		return
	}
	key := "limit:" + ev.InspectionLimit + ":" + FindingKey(ev.Method, pattern)
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.host(host, ev.Time)
	if h == nil {
		return
	}
	f := h.Findings[key]
	if f == nil {
		if len(h.Findings) >= maxFindingsPerHost && !evictScanner(h) {
			h.Dropped++
			h.DroppedLogin++
			s.dirty = true
			return
		}
		message := "Over the field limit"
		if ev.InspectionLimit == "body" {
			message = "Over the body inspection limit"
		}
		f = &Finding{LimitKind: ev.InspectionLimit, Method: ev.Method, Path: pattern, FirstSeen: ev.Time, Rules: []Rule{{ID: NoRuleID, Message: message}}, ContentClass: ev.ContentClass}
		h.Findings[key] = f
	}
	f.Count++
	if IsLocalEvent(ev) {
		f.Local++
	}
	if VerifiedLocalEvent(ev) {
		f.VerifiedLocal++
	}
	f.LastSeen = ev.Time
	f.Example = ev.Path
	f.EventID = ev.ID
	f.MaxURLFields = max(f.MaxURLFields, ev.URLFields)
	f.MaxBodyFields = max(f.MaxBodyFields, ev.BodyFields)
	bodyBytes := ev.ObservedBodyBytes
	if ev.CountsIncomplete {
		bodyBytes++
	} // lower bound proves a captured prefix was incomplete
	if bodyBytes >= f.MaxBodyBytes {
		f.MaxBodyBytes = bodyBytes
		f.BodyLimitBytes = ev.BodyLimitBytes
	}
	f.CountsIncomplete = f.CountsIncomplete || ev.CountsIncomplete
	if f.ContentClass != ev.ContentClass {
		f.ContentClass = "mixed"
	}
	s.dirty = true
}
