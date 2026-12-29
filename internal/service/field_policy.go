package service

import (
	"errors"
	"strings"

	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

// ErrSnapshotBusy prevents unbounded retention of compiled rule sets by slow requests.
var ErrSnapshotBusy = errors.New("previous inspection configuration still in use; retry save after requests finish")

func limitAction(e config.Effective, action string, denied, failed bool) string {
	if failed {
		if e.FailClosed && e.Mode == config.ModeBlock {
			return "fail_closed"
		}
		return "fail_open"
	}
	if denied {
		return "blocked"
	}
	if action == events.ActionWouldBlock {
		return "would_block"
	}
	return "allowed_partial"
}
func (s *Service) reportLimit(e config.Effective, p wire.InspectPayload, in limitInput, action, reason string, unusual bool, learned ...int) {
	learnedMax := 0
	if len(learned) > 0 {
		learnedMax = learned[0]
	}
	// Whoever chose to check only the start of large app data (not the default
	// of older versions) knows it: events and reports count such requests.
	if reason == "body" && action == "allowed_partial" && in.ContentClass == "structured" && e.StructuredOversize == config.OversizePrefix && len(p.Body) > 0 {
		return
	}
	count, limit, policy := 0, 0, action
	if reason == "fields" {
		count, limit, policy = in.BodyFields, e.MaxFields, e.FieldOverflow
		if in.URLFields > e.URLMaxFields {
			reason, count, limit, policy = "url_fields", in.URLFields, e.URLMaxFields, e.URLFieldOverflow
		} else {
			reason = "body_fields"
		}
	}
	if reason == "body_wait" {
		count, policy = in.BodyBytes, e.StructuredOversize
		if in.ContentClass == "upload" {
			policy = e.UploadOversize
		}
	}
	if reason == "body" {
		count, limit, policy = in.BodyBytes, e.MaxBodyKB*1024, e.StructuredOversize
		if in.ContentClass == "upload" {
			policy = e.UploadOversize
		}
		if policy == "legacy" || policy == "" {
			policy = "prefix"
			if e.RejectOversize {
				policy = "reject"
			}
		}
		if !p.BodyIncluded && declaresBody(p.Header) {
			reason, count, limit, policy = "missing_body", 0, 0, action
		}
	}
	exactPath, _, _ := strings.Cut(p.RequestURI, "?")
	byteLimit := e.MaxBodyKB * 1024
	if p.BodyTruncated && s.zoraxyBodyKB.Load() > 0 {
		byteLimit = min(byteLimit, int(s.zoraxyBodyKB.Load())*1024)
	}
	contentType, _ := limitContentType(p.Header)
	s.notifier.RecordLimit(alerts.LimitEvent{CountsIncomplete: in.Incomplete, ExactPath: exactPath, ByteLimit: byteLimit, BodyCut: p.BodyTruncated || len(p.Body) > e.MaxBodyKB*1024, UploadConfirmed: in.UploadConfirmed, ContentClass: in.ContentClass, WaitMS: in.WaitMS, InspectMS: in.InspectMS, TimeoutMS: e.BodyTimeoutMS, Host: config.CanonicalHost(p.Host), Method: p.Method, Path: p.RequestURI, ClientIP: p.ClientIP, Reason: reason, Action: action, Policy: policy, Counted: count, Limit: limit, Unusual: unusual, LearnedMax: learnedMax,
		EventID: in.EventID, Status: in.Status, UserAgent: headerValue(p.Header, "User-Agent"), ContentType: contentType, BodyBytes: len(p.Body)})
}

// Early resource failures also get a bounded event, not only an invisible
// counter. The usual FromRequest scrubbing applies, and no body is retained.
func (s *Service) recordEarlyLimit(snap *snapshot, e config.Effective, p wire.InspectPayload, reason, action string, status int, wait ...float64) {
	waitMS := 0.0
	if len(wait) > 0 {
		waitMS = wait[0]
	}
	id := events.NewID()
	outcome := limitAction(e, action, status >= 400, true)
	if reason == "request_head" { // refused for what the client sent, no failure of the WAF
		outcome = limitAction(e, action, action == events.ActionBlocked, false)
	}
	s.reportLimit(e, p, limitInput{WaitMS: waitMS, BodyBytes: len(p.Body), Incomplete: true, EventID: id, Status: status}, outcome, reason, false)
	ev := events.FromRequest(&engine.Request{ID: id, Host: p.Host, RouteID: p.RouteID, Method: p.Method, RawURI: p.RequestURI, ClientIP: p.ClientIP, Header: p.Header}, nil)
	ev.ClientIPClaimed = p.ClientIPClaimed
	fields, text := snap.cfg.QoSClassification()
	ev.Lane = classifyQoS(p, fields, text).String()
	ev.ClientIPChecked = p.ClientIPChecked
	ev.ClientIPVerified = p.ClientIPVerified
	ev.Time = s.opts.Now().UTC()
	ev.Engine = snap.cfg.Engine
	ev.RuleSet = snap.ruleSet
	ev.Revision = snap.cfg.Revision
	ev.Mode = e.Mode
	ev.Paranoia = e.ParanoiaLevel
	ev.Coverage = "unknown"
	ev.Action = action
	ev.Status = status
	ev.Error = "Inspection resource limit reached"
	// Saturated/deadline paths must not start another parser outside the
	// concurrency semaphore. Counts are explicitly unavailable here.
	in := limitInput{WaitMS: waitMS, BodyBytes: len(p.Body), Incomplete: true, ContentClass: "unknown"}
	policy := "unknown"
	stampLimits(&ev, e, in, policy)
	ev.InspectionLimit = reason
	ev.LimitAction = outcome
	switch reason {
	case "time", "capacity":
		ev.Error = ev.LimitExplanation()
	case "request_head":
		ev.Error = ""
	}
	s.ev.Add(ev)
}

// refuseHead decides about a request whose method, address or headers are too
// long to check (wire.HeadStatus). A blocking host refuses it whatever happens
// when checks fail: the client chose the length, and an attack could hide in it.
func (s *Service) refuseHead(snap *snapshot, e config.Effective, p wire.InspectPayload, status int) wire.InspectResult {
	p.RequestURI = p.RequestURI[:min(len(p.RequestURI), 4<<10)] // more is not shown anyway
	action, result := events.ActionWouldBlock, wire.InspectResult{Action: "allow"}
	s.mu.Lock()
	if e.Mode == config.ModeBlock {
		action, result = events.ActionBlocked, wire.InspectResult{Action: "deny", Status: status, Reason: "waf-request-head"}
		s.stats.Blocked++
	} else {
		s.stats.WouldBlock++
	}
	s.mu.Unlock()
	s.hist.RecordFlagged(action, events.MeansLimit)
	s.recordEarlyLimit(snap, e, p, "request_head", action, status)
	return result
}

// headerValue: the one value of a header (any case); empty when absent or sent
// more than once.
func headerValue(h map[string][]string, name string) string {
	value, seen := "", false
	for k, v := range h {
		if !strings.EqualFold(k, name) {
			continue
		}
		if seen || len(v) != 1 {
			return ""
		}
		seen, value = true, v[0]
	}
	return value
}
