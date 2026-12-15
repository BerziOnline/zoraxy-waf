package alerts

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"zoraxy-waf-plugin/internal/inspectiontext"
	"zoraxy-waf-plugin/internal/limitstats"
)

const maxLimitReportKeys = 64
const maxLimitIPs = 256

// A client that stops sending mid-request (body_wait) is usually a slow or
// broken connection: no notice, the report lists it. Only many different
// clients pausing on one host within a few minutes warn (slow-request attack).
const pauseWaveSources = 5
const pauseWaveWindow = 5 * time.Minute

// Individual notices share the existing 200-target delivery budget. Repeats
// above this admission cap stay in the summary, independent of tick frequency.
const LimitMessagesPerMinute = maxAlertTargetsPerTick

type LimitEvent struct {
	CountsIncomplete                                     bool
	ExactPath                                            string
	ByteLimit                                            int
	BodyCut                                              bool
	UploadConfirmed                                      bool
	ContentClass                                         string
	WaitMS, InspectMS                                    float64
	TimeoutMS                                            int
	Host, Method, Path, Reason, Action, ClientIP, Policy string
	Counted, Limit, LearnedMax                           int
	Unusual                                              bool
}
type LimitRow struct {
	CountsIncomplete bool            `json:"counts_incomplete,omitempty"`
	ExactPath        string          `json:"exact_path,omitempty"`
	ByteLimit        int             `json:"byte_limit,omitempty"`
	BodyCut          bool            `json:"body_cut,omitempty"`
	BudgetNotice     string          `json:"budget_notice,omitempty"`
	ContentClass     string          `json:"content_class,omitempty"`
	WaitMS           float64         `json:"wait_ms"`
	InspectMS        float64         `json:"inspect_ms"`
	TimeoutMS        int             `json:"timeout_ms,omitempty"`
	Host             string          `json:"host"`
	Method           string          `json:"method"`
	Path             string          `json:"path"`
	Reason           string          `json:"reason"`
	Action           string          `json:"action"`
	Policy           string          `json:"policy"`
	Counted          int             `json:"counted"`
	Limit            int             `json:"limit"`
	Count            uint64          `json:"count"`
	First            time.Time       `json:"first"`
	Last             time.Time       `json:"last"`
	DistinctIPs      int             `json:"distinct_ips"`
	IPsIncomplete    bool            `json:"distinct_ips_lower_bound,omitempty"`
	LearnedMax       int             `json:"learned_max,omitempty"`
	Unusual          bool            `json:"unusual_field_count,omitempty"`
	IPs              map[string]bool `json:"ips,omitempty"`     // journal only; stripped from messages
	Sources          []string        `json:"sources,omitempty"` // up to 3 client IPs, named in the message
}
type LimitReport struct {
	SampleReasons []string   `json:"sample_reasons"`
	Kind          string     `json:"kind"`
	Count         uint64     `json:"count"`
	Other         uint64     `json:"other_paths"`
	Rows          []LimitRow `json:"rows"`
	First         time.Time  `json:"first"`
	Last          time.Time  `json:"last"`
}
type limitBucket struct {
	Due   time.Time `json:"due"`
	First *LimitRow `json:"first,omitempty"`
	Rest  LimitRow  `json:"rest"`
}
type limitReportState struct {
	Keys           map[string]*limitBucket `json:"keys"`
	Other          map[string]*limitBucket `json:"other"`
	Singles        []LimitRow              `json:"singles,omitempty"`
	Minute         time.Time               `json:"minute"`
	Admitted       int                     `json:"admitted"`
	Sequence       uint64                  `json:"sequence"`
	DeliveryMinute time.Time               `json:"delivery_minute"`
	Deliveries     int                     `json:"deliveries"`
	Recorded       uint64                  `json:"recorded"`
	Queued         uint64                  `json:"queued"`
	Pauses         map[string]*pauseTrack  `json:"pauses,omitempty"`
	Waves          []LimitRow              `json:"waves,omitempty"`
}

// pauseTrack holds one host's client pauses of the last pauseWaveWindow.
type pauseTrack struct {
	Seen   map[string]*pauseSeen `json:"seen"`
	Method string                `json:"method"`
	Path   string                `json:"path"`
	Sent   time.Time             `json:"sent,omitempty"`
}
type pauseSeen struct {
	First, Last time.Time
	Count       uint64
}
type LimitReportStats struct{ Recorded, Queued, Pending uint64 }

func (n *Notifier) FlushLimitReports() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.saveAlertsLocked()
}

func (n *Notifier) LimitReportStats() LimitReportStats {
	n.mu.Lock()
	defer n.mu.Unlock()
	l := n.queue.Limits
	if l == nil {
		return LimitReportStats{}
	}
	return LimitReportStats{l.Recorded, l.Queued, l.Recorded - l.Queued}
}
func (s Settings) LimitReportWarning() string {
	if len(s.Sinks) == 0 {
		return "Limit blocks cannot be reported: no e-mail address or webhook configured."
	}
	if !s.Enabled {
		return "Limit blocks cannot be reported: alert delivery is disabled."
	}
	return ""
}
func limitKind(action string) string {
	switch action {
	case "blocked", "fail_closed":
		return "blocked"
	case "would_block":
		return "learning"
	default:
		return "partial"
	}
}
func (n *Notifier) limitStateLocked() *limitReportState {
	if n.queue.Limits == nil {
		n.queue.Limits = &limitReportState{}
	}
	l := n.queue.Limits
	if l.Keys == nil {
		l.Keys = map[string]*limitBucket{}
	}
	if l.Other == nil {
		l.Other = map[string]*limitBucket{}
	}
	return l
}
func addLimitRow(r *LimitRow, e LimitEvent, now time.Time) {
	if r.Count == 0 {
		*r = LimitRow{CountsIncomplete: e.CountsIncomplete, ContentClass: e.ContentClass, WaitMS: e.WaitMS, InspectMS: e.InspectMS, TimeoutMS: e.TimeoutMS, Host: e.Host, Method: e.Method, Path: e.Path, Reason: e.Reason, Action: e.Action, Policy: e.Policy, Counted: e.Counted, Limit: e.Limit, First: now, IPs: map[string]bool{}}
	}
	r.Count++
	if r.ExactPath == "" {
		r.ExactPath = bounded(e.ExactPath, 1024)
	}
	if r.ExactPath == e.ExactPath && e.BodyCut {
		r.BodyCut = true
		r.ByteLimit = e.ByteLimit
	}
	r.Last = now
	if e.Unusual && !r.Unusual {
		r.LearnedMax = e.LearnedMax
	}
	r.Unusual = r.Unusual || e.Unusual
	if ip, err := netip.ParseAddr(e.ClientIP); err == nil {
		// Empty sets are omitted by the journal's JSON encoder.
		if r.IPs == nil {
			r.IPs = make(map[string]bool)
		}
		value := ip.Unmap().String()
		if !r.IPs[value] {
			if len(r.IPs) < maxLimitIPs {
				r.IPs[value] = true
				r.DistinctIPs++
			} else {
				r.IPsIncomplete = true
			}
		}
	}
}

// RecordLimit does no I/O on the inspection path. Counts are retained even
// while delivery is disabled or its outbox is full; only optional kinds opt out.
// The journal is checkpointed by the single alert tick, like existing receipts.
func (n *Notifier) RecordLimit(e LimitEvent) {
	// Upload prefixes remain in events/history and scheduled reports, never in
	// the push outbox. Do not silence field notices or rejected uploads.
	if e.UploadConfirmed && e.ContentClass == "upload" && e.Reason == "body" && e.Action == "allowed_partial" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	kind := limitKind(e.Action)
	if kind == "partial" && !n.settings.LimitPartialAlerts || kind == "learning" && !n.settings.LearningLimitAlerts {
		return
	}
	switch e.Reason {
	case "url_fields", "body_fields", "fields", "body", "body_wait", "missing_body", "json_depth", "json_memory", "time", "capacity":
	default:
		return
	}
	if !limitstats.ValidHost(e.Host) {
		e.Host = "unknown"
	}
	if !limitstats.ValidMethod(e.Method) {
		e.Method = "UNKNOWN"
	}
	e.Path = limitstats.Normalise(e.Path)
	if !limitstats.ValidPath(e.Path) {
		e.Path = "/"
	}
	e.Policy = bounded(e.Policy, 64)
	e.Counted = max(e.Counted, 0)
	e.Limit = max(e.Limit, 0)
	now := n.now().UTC()
	l := n.limitStateLocked()
	if e.Reason == "body_wait" && !(kind == "blocked" && n.settings.LimitBlockDelivery == "every_block") {
		if kind == "blocked" {
			n.notePauseLocked(l, e, now)
		}
		return
	}
	l.Recorded++
	n.queue.dirty = true
	if l.Minute.IsZero() || !now.Before(l.Minute.Add(time.Minute)) {
		l.Minute = now
		l.Admitted = 0
	}
	if kind == "blocked" && n.settings.LimitBlockDelivery == "every_block" && l.Admitted < LimitMessagesPerMinute && len(l.Singles) < LimitMessagesPerMinute {
		var row LimitRow
		addLimitRow(&row, e, now)
		l.Singles = append(l.Singles, row)
		l.Admitted++
		return
	}
	key := strings.Join([]string{kind, e.Host, e.Method, e.Path, e.Reason}, "\x00")
	b := l.Keys[key]
	if b == nil {
		minutes := n.settings.LimitAlertWindowMinutes
		if minutes == 0 {
			minutes = 15
		}
		if len(l.Keys) < maxLimitReportKeys {
			b = &limitBucket{Due: now.Add(time.Duration(minutes) * time.Minute)}
			l.Keys[key] = b
			if n.settings.LimitBlockDelivery != "every_block" || kind != "blocked" {
				b.First = &LimitRow{}
				addLimitRow(b.First, e, now)
				return
			}
		} else {
			b = l.Other[kind]
			if b == nil {
				b = &limitBucket{Due: now.Add(time.Duration(minutes) * time.Minute)}
				l.Other[kind] = b
			}
		}
	}
	addLimitRow(&b.Rest, e, now)
}

// notePauseLocked counts a blocked client pause towards its host's wave and
// stages one warning once pauseWaveSources different clients paused within
// pauseWaveWindow, at most once per cooldown.
func (n *Notifier) notePauseLocked(l *limitReportState, e LimitEvent, now time.Time) {
	ip, err := netip.ParseAddr(e.ClientIP)
	if err != nil {
		return
	}
	addr := ip.Unmap().String()
	if l.Pauses == nil {
		l.Pauses = map[string]*pauseTrack{}
	}
	for host, t := range l.Pauses {
		for a, s := range t.Seen {
			if now.Sub(s.Last) >= pauseWaveWindow {
				delete(t.Seen, a)
			}
		}
		if len(t.Seen) == 0 && host != e.Host && now.Sub(t.Sent) >= pauseCooldown(n.settings) {
			delete(l.Pauses, host)
		}
	}
	t := l.Pauses[e.Host]
	if t == nil {
		if len(l.Pauses) >= maxLimitReportKeys {
			return
		}
		t = &pauseTrack{Seen: map[string]*pauseSeen{}, Method: e.Method, Path: e.Path}
		l.Pauses[e.Host] = t
	}
	if len(t.Seen) == 0 {
		t.Method, t.Path = e.Method, e.Path
	} else if t.Method != e.Method || t.Path != e.Path {
		t.Method, t.Path = "*", "*"
	}
	s := t.Seen[addr]
	if s == nil {
		if len(t.Seen) >= maxLimitIPs {
			return
		}
		s = &pauseSeen{First: now}
		t.Seen[addr] = s
	}
	s.Last = now
	s.Count++
	n.queue.dirty = true
	if len(t.Seen) < pauseWaveSources || !t.Sent.IsZero() && now.Sub(t.Sent) < pauseCooldown(n.settings) || len(l.Waves) >= maxLimitReportKeys {
		return
	}
	row := LimitRow{Host: e.Host, Method: t.Method, Path: t.Path, Reason: "body_wait", Action: e.Action, Policy: e.Policy, ContentClass: e.ContentClass, IPs: map[string]bool{}}
	for a, s := range t.Seen {
		row.IPs[a] = true
		row.DistinctIPs++
		row.Count += s.Count
		if row.First.IsZero() || s.First.Before(row.First) {
			row.First = s.First
		}
		if s.Last.After(row.Last) {
			row.Last = s.Last
		}
	}
	l.Waves = append(l.Waves, row)
	l.Recorded += row.Count
	t.Sent = now
	clear(t.Seen)
}

func pauseCooldown(s Settings) time.Duration {
	return max(time.Duration(s.CooldownMin)*time.Minute, pauseWaveWindow)
}

// limitSources names up to n of the recorded client IPs in address order.
func limitSources(ips map[string]bool, n int) []string {
	list := make([]netip.Addr, 0, len(ips))
	for s := range ips {
		if ip, err := netip.ParseAddr(s); err == nil {
			list = append(list, ip)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Less(list[j]) })
	if len(list) > n {
		list = list[:n]
	}
	var out []string
	for _, ip := range list {
		out = append(out, ip.String())
	}
	return out
}

func bounded(s string, n int) string {
	if len(s) > n {
		return strings.Clone(s[:n])
	}
	return strings.Clone(s)
}

func reportAlert(kind string, rows []LimitRow, other uint64, first, last time.Time) Alert {
	r := &LimitReport{Kind: kind, Rows: rows, Other: other, Count: other, First: first, Last: last}
	title, severity := "Inspection limit blocked a request", "warning"
	outcome := "Blocked; nothing reached the app."
	if kind != "blocked" && kind != "pause_wave" {
		severity = "info"
		title = "Request not fully inspected"
		outcome = "Passed with an inspection gap; unchecked input may have reached the app."
	}
	if kind == "learning" {
		title = "Inspection limit would block"
		outcome = "Learning/report mode: not blocked; the app may have received this request."
	}
	if kind == "pause_wave" {
		title = "Many clients stopped sending mid-request"
	}
	var text strings.Builder
	for i := range rows {
		v := &rows[i]
		v.Sources = limitSources(v.IPs, 3)
		v.IPs = nil
		r.Count += v.Count
		if r.First.IsZero() || v.First.Before(r.First) {
			r.First = v.First
		}
		if v.Last.After(r.Last) {
			r.Last = v.Last
		}
		distinct := fmt.Sprint(v.DistinctIPs)
		if v.IPsIncomplete {
			distinct = "at least " + distinct
		}
		hasBudget := v.BudgetNotice != "" && (v.Reason == "fields" || v.Reason == "body_fields" || v.Reason == "url_fields")
		measurement := inspectiontext.LimitExplanation(v.Reason, v.Action, v.ContentClass, v.Counted, v.Limit, v.WaitMS, v.InspectMS, v.TimeoutMS, inspectiontext.Context{CountIncomplete: v.Reason != "url_fields" && (v.BodyCut || v.CountsIncomplete), MeasurementOnly: hasBudget})
		if hasBudget {
			measurement += " " + v.BudgetNotice
		}
		requests := "requests"
		if v.Count == 1 {
			requests = "request"
		}
		measurement = strings.TrimSpace(measurement)
		if measurement != "" && !strings.HasSuffix(measurement, ".") {
			measurement += "."
		}
		fmt.Fprintf(&text, "%s %s %s:", Code(v.Host), Code(v.Method), Code(v.Path))
		if measurement != "" {
			fmt.Fprintf(&text, " %s ·", measurement)
		}
		fmt.Fprintf(&text, " %d %s, %s to %s", v.Count, requests, v.First.Format(time.RFC3339), v.Last.Format(time.RFC3339))
		if len(v.Sources) > 0 {
			named := make([]string, len(v.Sources))
			for i, ip := range v.Sources {
				named[i] = Code(ip)
			}
			if v.DistinctIPs == 1 && !v.IPsIncomplete {
				fmt.Fprintf(&text, ", from client IP %s", named[0])
			} else {
				fmt.Fprintf(&text, ", from %s client IPs: %s", distinct, strings.Join(named, ", "))
				if more := v.DistinctIPs - len(named); more > 0 {
					fmt.Fprintf(&text, " and %d more", more)
				}
			}
		} else if v.DistinctIPs > 0 {
			ipLabel := "IPs"
			if v.DistinctIPs == 1 {
				ipLabel = "IP"
			}
			fmt.Fprintf(&text, ", %s distinct client %s", distinct, ipLabel)
		} else if v.IPsIncomplete {
			text.WriteString(", client IPs not recorded")
		}
		text.WriteByte('.')
		if v.Unusual {
			fmt.Fprintf(&text, " Unusual field count (previous learned maximum %d).", v.LearnedMax)
		}
		text.WriteByte('\n')
	}
	if other > 0 {
		requests := "requests"
		if other == 1 {
			requests = "request"
		}
		fmt.Fprintf(&text, "Other paths: %d %s (details coalesced to keep this report bounded).\n", other, requests)
	}
	if len(rows) == 0 {
		text.WriteString(outcome)
	}
	if kind == "pause_wave" {
		fmt.Fprintf(&text, "So many clients breaking off within %d minutes is unusual: it can be a slow-request attack that ties up connections. The requests stay blocked; if the clients are yours, check their connection.\n", int(pauseWaveWindow/time.Minute))
	}
	return Alert{Severity: severity, Title: title, Message: text.String(), LimitReport: r}
}

// queueLimitLocked transfers counts only after a destination-bearing immutable
// envelope has entered the outbox. Queue pressure leaves the aggregate intact.
func (n *Notifier) queueLimitLocked(kind string, rows []LimitRow, other uint64, first, last, now time.Time, sampleReasons ...string) bool {
	if n.queueBlocked || len(n.queue.Entries)+len(n.queue.Legacy) >= maxQueuedAlerts {
		return false
	}
	receivers, err := reportReceivers(n.settings)
	if err != nil || len(receivers) == 0 {
		return false
	}
	targets := map[string]string{}
	for _, r := range receivers {
		for _, d := range r.targets {
			targets[d.Key] = deliveryPending
		}
	}
	if len(targets) == 0 {
		return false
	}
	l := n.limitStateLocked()
	reasons := map[string]bool{}
	for _, r := range rows {
		reasons[r.Reason] = true
	}
	for _, r := range sampleReasons {
		if r != "" {
			reasons[r] = true
		}
	}
	samples := make([]string, 0, len(reasons))
	for r := range reasons {
		samples = append(samples, r)
	}
	sort.Strings(samples)
	var a Alert
	for i := range rows {
		if n.fieldBudgetNotice != nil {
			rows[i].BudgetNotice = n.fieldBudgetNotice(rows[i])
		}
	}
	for {
		a = reportAlert(kind, rows, other, first, last)
		a.LimitReport.SampleReasons = samples
		a.Message += " Reasons: " + strings.Join(samples, ", ") + "."
		if other > 0 {
			a.Message += fmt.Sprintf(" Report interval: %s to %s.", a.LimitReport.First.Format(time.RFC3339), a.LimitReport.Last.Format(time.RFC3339))
		}
		a.Key = fmt.Sprintf("limit-report:%d", l.Sequence+1)
		a.Version = 1
		a.Time = now.UTC()
		a.Source = n.source
		b, err := json.Marshal(a)
		if err != nil {
			return false
		}
		if len(b) <= maxAlertBytes {
			break
		}
		if len(rows) == 0 {
			return false
		}
		v := rows[len(rows)-1]
		other += v.Count
		if first.IsZero() || v.First.Before(first) {
			first = v.First
		}
		if v.Last.After(last) {
			last = v.Last
		}
		rows = rows[:len(rows)-1]
	}
	l.Sequence++
	l.Queued += a.LimitReport.Count
	n.queue.Entries = append(n.queue.Entries, &queuedAlert{Alert: a, Targets: targets, Until: now.Add(alertRetryLifetime)})
	n.queue.dirty = true
	return true
}
func (n *Notifier) stageLimitReportsLocked(now time.Time) {
	l := n.queue.Limits
	if l == nil {
		return
	}
	if !n.settings.Enabled || n.settings.LimitReportWarning() != "" {
		return
	}
	// Fixed admission minute also bounds new envelopes when Tick is called often.
	if l.Minute.IsZero() || !now.Before(l.Minute.Add(time.Minute)) {
		l.Minute = now
		l.Admitted = 0
	}
	for len(l.Singles) > 0 {
		row := l.Singles[0]
		if !n.queueLimitLocked("blocked", []LimitRow{row}, 0, time.Time{}, time.Time{}, now) {
			break
		}
		l.Singles = l.Singles[1:]
	}
	for len(l.Waves) > 0 {
		if !n.queueLimitLocked("pause_wave", []LimitRow{l.Waves[0]}, 0, time.Time{}, time.Time{}, now) {
			break
		}
		l.Waves = l.Waves[1:]
	}
	keys := make([]string, 0, len(l.Keys))
	for key := range l.Keys {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, kind := range []string{"blocked", "partial", "learning"} {
		var firstRows []LimitRow
		var firstKeys []string
		for _, key := range keys {
			b := l.Keys[key]
			if b == nil {
				continue
			}
			if b.First != nil && limitKind(b.First.Action) == kind {
				firstRows = append(firstRows, *b.First)
				firstKeys = append(firstKeys, key)
			}
		}
		if len(firstRows) > 0 && l.Admitted < LimitMessagesPerMinute && n.queueLimitLocked(kind, firstRows, 0, time.Time{}, time.Time{}, now) {
			for _, key := range firstKeys {
				l.Keys[key].First = nil
			}
			l.Admitted++
		}
		var rows []LimitRow
		var due []string
		for _, key := range keys {
			b := l.Keys[key]
			if b == nil {
				continue
			}
			if b.First == nil && !now.Before(b.Due) && strings.HasPrefix(key, kind+"\x00") {
				due = append(due, key)
				if b.Rest.Count > 0 {
					rows = append(rows, b.Rest)
				}
			}
		}
		var other uint64
		var first, last time.Time
		otherReason := ""
		overflow := l.Other[kind]
		if overflow != nil && !now.Before(overflow.Due) {
			other = overflow.Rest.Count
			otherReason = overflow.Rest.Reason
			first, last = overflow.Rest.First, overflow.Rest.Last
		}
		if len(rows) == 0 && other == 0 {
			for _, key := range due {
				delete(l.Keys, key)
			}
			continue
		}
		if l.Admitted < LimitMessagesPerMinute && n.queueLimitLocked(kind, rows, other, first, last, now, otherReason) {
			for _, key := range due {
				delete(l.Keys, key)
			}
			if other > 0 {
				delete(l.Other, kind)
			}
			l.Admitted++
		}
	}
}
