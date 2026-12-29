package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"zoraxy-waf-plugin/internal/admission"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/limitstats"
)

func (s *Service) inspectionOptions(snap *snapshot, e config.Effective, r *engine.Request, path string) (engine.Options, []string) {
	o := engine.Options{ParanoiaLevel: e.ParanoiaLevel, MaxFields: e.MaxFields, FieldOverflow: e.FieldOverflow, URLMaxFields: e.URLMaxFields, URLFieldOverflow: e.URLFieldOverflow}
	ids := []string{}
	if snap.engine.Capabilities().RuleExclusions {
		if len(e.Methods) > 0 && !config.IsCRSMethod(r.Method) && e.AllowsMethod(r.Method) {
			o.Exclusions = append(o.Exclusions, engine.Exclusion{RuleID: config.MethodRuleID})
		}
		for _, ex := range snap.cfg.Exceptions {
			if snap.cfg.InForce(ex, s.Now()) && ex.MatchesScope(r.Host, r.RouteID, r.Method, path) {
				o.Exclusions = append(o.Exclusions, engine.Exclusion{Protocol: ex.Protocol, MediaType: ex.MediaType, RuleID: ex.RuleID, Argument: ex.Argument, AllRules: ex.AllRules})
				ids = append(ids, ex.ID)
			}
		}
	}
	return o, ids
}

type SelfCheck struct {
	Detected               bool   `json:"detected"`
	Name                   string `json:"name"`
	Pass                   bool   `json:"pass"`
	Action                 string `json:"action"`
	Reason                 string `json:"reason,omitempty"`
	Error                  string `json:"error,omitempty"`
	Fields                 int    `json:"fields,omitempty"`
	CheckedFields          *int   `json:"checked_fields,omitempty"`
	CheckedFieldsFromLimit bool   `json:"checked_fields_from_limit,omitempty"`
	// LimitRejected: the bulk probe (body fields only, no query) was
	// rejected by the configured body field limit 200005. That is the
	// configured behaviour, so it passes; Limit is that body limit.
	LimitRejected bool `json:"limit_rejected,omitempty"`
	Limit         int  `json:"limit,omitempty"`
}

func bulkLimitRejected(reason string) bool {
	return reason == "waf-"+strconv.Itoa(config.FieldLimitRuleBody)
}

type SelfTestResult struct {
	Host     string      `json:"host"`
	Mode     string      `json:"mode"`
	Revision uint64      `json:"revision"`
	Checks   []SelfCheck `json:"checks"`
}

var ErrSelfTestStopped = errors.New("service stopped")

// SelfTest uses the current compiled engine and its slot budget, but never the
// recording pipeline. Synthetic checks cannot alter operational observations.
func (s *Service) SelfTest(ctx context.Context, host string) (SelfTestResult, error) {
	host = config.CanonicalHost(strings.TrimSpace(host))
	if !limitstats.ValidHost(host) {
		return SelfTestResult{}, errors.New("choose a valid host")
	}
	snap := s.acquire()
	if snap == nil {
		return SelfTestResult{}, ErrSelfTestStopped
	}
	defer s.release(snap)
	const path = "/__waf_selftest"
	e := snap.cfg.EffectiveRequest(host, host, "POST", path, s.Now())
	result := SelfTestResult{Host: host, Mode: e.Mode, Revision: snap.cfg.Revision, Checks: []SelfCheck{}}
	values := make([]int, 4800)
	for i := range values {
		values[i] = i
	}
	bulk, _ := json.Marshal(map[string]any{"ids": values})
	probes := []struct {
		name string
		body []byte
	}{{"benign", []byte(`{"id":"42","name":"tom"}`)}, {"case-sqli", []byte(`{"id":"1' OR 1=1--","ID":"42"}`)}, {"bulk-4800", bulk}}
	for _, probe := range probes {
		check := SelfCheck{Name: probe.name, Action: "allow"}
		if probe.name == "bulk-4800" {
			check.Fields = len(values)
		}
		run := func() {
			if e.Mode == config.ModeOff {
				check.Error = "Inspection is off for this host"
				return
			}
			checkCtx, cancel := context.WithTimeout(ctx, time.Duration(e.BodyTimeoutMS)*time.Millisecond)
			defer cancel()
			release, outcome := s.admit(checkCtx, admission.Heavy, "", len(probe.body))
			defer release()
			if outcome != admission.Started {
				check.Error = "WAF busy: no free check place in time"
				return
			}
			req := &engine.Request{ID: "selftest", Method: "POST", RawURI: path, Host: host, RouteID: host, ClientIP: "127.0.0.1", Proto: "HTTP/1.1", Header: map[string][]string{"Content-Type": {"application/json"}, "Content-Length": {strconv.Itoa(len(probe.body))}, "User-Agent": {"waf-selftest/2.0"}}, Body: probe.body}
			if len(req.Body) > e.MaxBodyKB*1024 {
				req.Body = req.Body[:e.MaxBodyKB*1024]
				req.BodyTruncated = true
			}
			o, _ := s.inspectionOptions(snap, e, req, path)
			d, err := snap.engine.Inspect(checkCtx, req, o)
			if err == nil && !d.Interrupted {
				err = checkCtx.Err()
			}
			if err != nil {
				check.Error = "WAF check did not finish"
				if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
					check.Error = "WAF busy: the check started but did not finish"
				}
				return
			}
			if probe.name == "bulk-4800" && !req.BodyTruncated && !d.Interrupted && d.InspectionLimit == "" && snap.engine.Capabilities().Name == "coraza" {
				checked := len(values)
				if d.FieldLimit {
					checked = min(checked, e.MaxFields)
					check.CheckedFieldsFromLimit = true
				}
				check.CheckedFields = &checked
			}
			if req.BodyTruncated && (e.StructuredOversize == "reject" || (e.StructuredOversize == "legacy" || e.StructuredOversize == "") && e.RejectOversize) && !d.Interrupted {
				d.Interrupted = true
				d.Status = 413
				check.Reason = "waf-body-too-large"
			}
			if probe.name == "case-sqli" {
				for _, m := range d.Matches {
					if m.RuleID >= 942000 && m.RuleID < 943000 {
						check.Reason = fmt.Sprintf("waf-%d", m.RuleID)
						check.Detected = true
						break
					}
				}
			}
			if d.Interrupted && e.Mode == config.ModeBlock {
				check.Action = "deny"
				if check.Reason == "" {
					check.Reason = denyReason(d)
				}
				if probe.name == "bulk-4800" && bulkLimitRejected(check.Reason) {
					check.LimitRejected = true
					check.Limit = e.MaxFields
				}
			}
		}
		run()
		check.Pass = check.Error == "" && (check.Action == "allow" || check.LimitRejected)
		if probe.name == "case-sqli" {
			check.Pass = check.Error == "" && check.Detected && (e.Mode != config.ModeBlock || check.Action == "deny")
		}
		result.Checks = append(result.Checks, check)
	}
	return result, nil
}
