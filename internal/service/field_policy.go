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
	s.reportLimit(e, p, limitInput{WaitMS: waitMS, BodyBytes: len(p.Body), Incomplete: true, EventID: id, Status: status}, limitAction(e, action, status >= 400, true), reason, false)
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
	ev.LimitAction = limitAction(e, action, status >= 400, true)
	if reason == "time" || reason == "capacity" {
		ev.Error = ev.LimitExplanation()
	}
	s.ev.Add(ev)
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
