package service

import (
	"context"
	"runtime"
	"sort"
	"sync"
	"time"
	"zoraxy-waf-plugin/internal/admission"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

type handlerEntryKey struct{}
type LaneStats struct {
	Checked      uint64  `json:"checked"`
	Inspected    uint64  `json:"inspected"`
	NeverStarted uint64  `json:"never_started"`
	FinishedLate uint64  `json:"finished_late"`
	CorePassed   uint64  `json:"core_passed"`
	ClientShare  uint64  `json:"client_share"`
	WaitP95MS    float64 `json:"wait_p95_ms"`
	InspectP95MS float64 `json:"inspect_p95_ms"`
}
type QoSStats struct {
	Light LaneStats       `json:"light"`
	Heavy LaneStats       `json:"heavy"`
	State admission.State `json:"state"`
}
type laneMetrics struct {
	stats         LaneStats
	wait, inspect [1024]float64
	nw, ni        uint64
}
type coalescedRejection struct {
	event      events.Event
	minute     int64
	additional uint64
}
type qosMetrics struct {
	mu         sync.Mutex
	lanes      [2]laneMetrics
	rejections map[string]coalescedRejection
}

func percentile(a [1024]float64, n uint64) float64 {
	if n == 0 {
		return 0
	}
	v := append([]float64(nil), a[:min(n, 1024)]...)
	sort.Float64s(v)
	return v[(len(v)-1)*95/100]
}
func (m *qosMetrics) rejected(l admission.Lane, o admission.Outcome, wait float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v := &m.lanes[l]
	v.stats.NeverStarted++
	if o == admission.CorePassed {
		v.stats.CorePassed++
	}
	if o == admission.ClientShare {
		v.stats.ClientShare++
	}
	v.wait[v.nw%1024] = wait
	v.nw++
}
func (m *qosMetrics) finished(l admission.Lane, wait, inspect float64, late, core, checked bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v := &m.lanes[l]
	v.stats.Inspected++
	if checked {
		v.stats.Checked++
	}
	if late {
		v.stats.FinishedLate++
	}
	if core {
		v.stats.CorePassed++
	}
	v.wait[v.nw%1024] = wait
	v.nw++
	v.inspect[v.ni%1024] = inspect
	v.ni++
}
func (s *Service) QoS() QoSStats {
	m := &s.qosMetrics
	m.mu.Lock()
	lanes := m.lanes
	m.mu.Unlock()
	out := QoSStats{}
	for i, p := range []*LaneStats{&out.Light, &out.Heavy} {
		v := &lanes[i]
		*p = v.stats
		p.WaitP95MS = percentile(v.wait, v.nw)
		p.InspectP95MS = percentile(v.inspect, v.ni)
	}
	if s.qos != nil {
		out.State = s.qos.State()
	}
	return out
}
func (s *Service) admit(ctx context.Context, l admission.Lane, client string, bodyBytes int) (func(), admission.Outcome) {
	return s.qos.Admit(ctx, l, client, bodyBytes)
}
func (s *Service) refreshQoS() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	l, h := s.current.cfg.QoSLimits(runtime.GOMAXPROCS(0))
	s.qos.Resize(admission.Limits{Total: l, Heavy: h})
}
func (s *Service) qosRejected(snap *snapshot, e config.Effective, p wire.InspectPayload, l admission.Lane, o admission.Outcome, entry time.Time) (wire.InspectResult, error) {
	result := wire.InspectResult{Action: "allow"}
	action, status := events.ActionError, 503
	policy := o == admission.ClientShare
	if policy {
		action, status = events.ActionWouldBlock, 429
		if e.Mode == config.ModeBlock {
			action = events.ActionBlocked
			result = wire.InspectResult{Action: "deny", Status: 429, Reason: "waf-client-share"}
		}
	}
	s.mu.Lock()
	if policy {
		if result.Action == "deny" {
			s.stats.Blocked++
		} else {
			s.stats.WouldBlock++
		}
	} else {
		s.stats.Saturated++
	}
	s.mu.Unlock()
	if policy {
		s.hist.RecordFlagged(action, events.MeansLimit)
	} else {
		s.hist.Record(action)
	}
	ev := events.FromRequest(&engine.Request{ID: events.NewID(), Host: p.Host, RouteID: p.RouteID, Method: p.Method, RawURI: p.RequestURI, ClientIP: p.ClientIP, Header: p.Header}, nil)
	ev.ClientIPClaimed = p.ClientIPClaimed
	ev.ClientIPChecked = p.ClientIPChecked
	ev.ClientIPVerified = p.ClientIPVerified
	ev.Time = s.Now().UTC()
	ev.Lane = l.String()
	ev.CorePassed = o == admission.CorePassed
	ev.Engine = snap.cfg.Engine
	ev.RuleSet = snap.ruleSet
	ev.Revision = snap.cfg.Revision
	ev.Mode = e.Mode
	ev.Paranoia = e.ParanoiaLevel
	ev.Coverage = "unknown"
	ev.Action = action
	ev.Status = status
	ev.InspectionLimit = string(o)
	ev.Error = events.CapacityExhausted
	ev.NotInspected = true
	ev.CoalescedCount = 1
	in := limitInput{WaitMS: float64(s.opts.InspectionNow().Sub(entry)) / 1e6, BodyBytes: len(p.Body), Incomplete: true, ContentClass: "unknown"}
	stampLimits(&ev, e, in, "unknown")
	ev.LimitAction = limitAction(e, action, result.Action == "deny", !policy)
	if o == admission.Deadline {
		ev.Error = "Not started: insufficient time before the inspection deadline"
	}
	if o == admission.CoreWindow {
		ev.Error = "Not started: estimated finish exceeds the core deadline"
	}
	if ev.CorePassed {
		ev.Error = "Not started: core already passed it on"
	}
	if policy {
		ev.Error = "Client share exceeded: request not inspected"
	}
	// Feed each rejection into the existing counted/coalesced capacity alert
	// pipeline. Event coalescing must never silence notifications.
	reason := "capacity"
	if policy {
		reason = "client_share"
	}
	s.reportLimit(e, p, in, ev.LimitAction, reason, false)
	s.recordQoSRejection(ev)
	if policy {
		return result, nil
	}
	return result, errSaturated
}

// First rejection is immediately visible; repeats are one additional-count
// summary per client/lane/host/minute, on the minute boundary or shutdown.
// Neither record claims to have inspected the request. Memory is bounded.
func (s *Service) recordQoSRejection(ev events.Event) {
	m := &s.qosMetrics
	m.mu.Lock()
	if m.rejections == nil {
		m.rejections = make(map[string]coalescedRejection)
	}
	minute := ev.Time.Unix() / 60
	key := admission.ClientKey(ev.ClientIP) + "\n" + admission.ClientKey(ev.ClientIPClaimed) + "\n" + ev.Lane + "\n" + ev.Host + "\n" + ev.InspectionLimit + "\n" + ev.Action
	if v, ok := m.rejections[key]; ok && v.minute == minute {
		v.additional++
		m.rejections[key] = v
		m.mu.Unlock()
		return
	}
	emit := s.flushQoSLocked(minute, false)
	if len(m.rejections) >= 1024 {
		emit = append(emit, s.flushQoSLocked(minute, true)...)
	}
	m.rejections[key] = coalescedRejection{event: ev, minute: minute}
	emit = append(emit, ev)
	m.mu.Unlock()
	for _, event := range emit {
		s.ev.Add(event)
	}
}
func (s *Service) flushQoSLocked(minute int64, all bool) (emit []events.Event) {
	for k, v := range s.qosMetrics.rejections {
		if all || v.minute < minute {
			if v.additional > 0 {
				v.event.ID = events.NewID()
				v.event.CoalescedCount = v.additional
				v.event.Error = "Additional rejections in the same minute: " + v.event.Error
				emit = append(emit, v.event)
			}
			delete(s.qosMetrics.rejections, k)
		}
	}
	return
}
func (s *Service) flushQoS(all bool) {
	s.qosMetrics.mu.Lock()
	emit := s.flushQoSLocked(s.Now().Unix()/60, all)
	s.qosMetrics.mu.Unlock()
	for _, event := range emit {
		s.ev.Add(event)
	}
}
