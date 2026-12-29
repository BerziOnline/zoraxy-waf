package service

import (
	"strings"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

// No parser, additional transaction or engine work on the saturated path. A
// known byte violation under an explicit rejecting policy is not fail-open.
// Multipart classification needs parsing. At capacity, classify its unknown
// remainder conservatively as upload, never approve a possible unseen file.
func (s *Service) knownOversizeAtCapacity(snap *snapshot, e config.Effective, p wire.InspectPayload, lane string) (wire.InspectResult, bool) {
	if !p.BodyIncluded || !p.BodyTruncated && len(p.Body) <= e.MaxBodyKB*1024 {
		return wire.InspectResult{}, false
	}
	if pausedWithin(p, e.MaxBodyKB*1024) {
		// The client paused: nothing is known to be over the limit.
		return wire.InspectResult{}, false
	}
	class := "upload"
	ct, ambiguous := limitContentType(p.Header)
	ct, _, _ = strings.Cut(strings.ToLower(ct), ";")
	ct = strings.TrimSpace(ct)
	if !ambiguous && (ct == "application/json" || strings.HasSuffix(ct, "+json") || ct == "application/x-www-form-urlencoded" || ct == "application/xml" || strings.HasSuffix(ct, "+xml") || strings.HasPrefix(ct, "text/")) {
		class = "structured"
	}
	policy := e.UploadOversize
	if class == "structured" {
		policy = e.StructuredOversize
	}
	if policy != "reject" {
		return wire.InspectResult{}, false
	}
	ev := events.FromRequest(&engine.Request{ID: events.NewID(), Host: p.Host, RouteID: p.RouteID, Method: p.Method, RawURI: p.RequestURI, ClientIP: p.ClientIP, Header: p.Header}, nil)
	ev.ClientIPClaimed = p.ClientIPClaimed
	ev.Lane = lane
	ev.ClientIPChecked = p.ClientIPChecked
	ev.ClientIPVerified = p.ClientIPVerified
	ev.Time = s.Now()
	ev.Engine = snap.cfg.Engine
	ev.RuleSet = snap.ruleSet
	ev.Revision = snap.cfg.Revision
	ev.Mode = e.Mode
	ev.Paranoia = e.ParanoiaLevel
	ev.Coverage = "unknown"
	ev.Error = events.CapacityExhausted + "; known oversized body rejected by policy"
	ev.NotInspected = true
	ev.InspectionLimit = "body"
	ev.Status = 413
	ev.Action = events.ActionWouldBlock
	result := wire.InspectResult{Action: "allow", EventID: ev.ID}
	if e.Mode == config.ModeBlock {
		ev.Action = events.ActionBlocked
		result.Action = "deny"
		result.Status = 413
		result.Reason = "waf-body-too-large"
	}
	stampLimits(&ev, e, limitInput{BodyBytes: len(p.Body), ContentClass: class, Incomplete: true}, policy)
	ev.LimitAction = limitAction(e, ev.Action, result.Action == "deny", false)
	s.mu.Lock()
	s.stats.Saturated++
	if ev.Action == events.ActionBlocked {
		s.stats.Blocked++
	} else {
		s.stats.WouldBlock++
	}
	s.mu.Unlock()
	if result.Action == "deny" {
		s.hist.RecordFlagged(ev.Action, events.MeansLimit)
	} else {
		s.hist.Record(events.ActionError)
	}
	s.ev.Add(ev)
	s.reportLimit(e, p, limitInput{BodyBytes: len(p.Body), ContentClass: class, Incomplete: true, EventID: ev.ID, Status: ev.Status}, ev.LimitAction, "body", false)
	if e.Mode == config.ModeLearn || e.Mode == config.ModeReport {
		s.learn.Observe(config.CanonicalHost(p.Host), s.Now())
		s.learn.RecordLimit(config.CanonicalHost(p.Host), ev)
	}
	return result, true
}
