// Package alerts pushes a few operationally relevant conditions to external
// monitoring/reporting systems. Design rules:
//
//   - Off by default and free when off: the request path only increments an
//     atomic counter; everything else runs in one background goroutine.
//   - Three receiver formats: a generic JSON webhook (any monitoring system,
//     n8n, custom receivers), a "text" webhook compatible with Mattermost
//     and Slack incoming webhooks, optionally mentioning someone on warnings,
//     and e-mail through one SMTP server (mail.go).
//   - Each condition has a key and a cooldown, so a flapping engine or a long
//     attack never floods the receiver.
//   - Automatic delivery uses a bounded outbox and cooldown-paced retries;
//     manual sends return partial errors without starting background retries.
//     Neither path blocks request inspection.
package alerts

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Settings is the persisted configuration (part of config.Config).
type Settings struct {
	LimitBlockDelivery      string `json:"limit_block_delivery"`
	LimitAlertWindowMinutes int    `json:"limit_alert_window_minutes"`
	LimitPartialAlerts      bool   `json:"limit_partial_alerts"`
	LearningLimitAlerts     bool   `json:"learning_limit_alerts"`
	Enabled                 bool   `json:"enabled"`
	Sinks                   []Sink `json:"sinks"`
	// Burst fires when at least BurstCount attacks (blocked or recorded) were
	// seen within BurstWindowMin minutes and, once a full day of history
	// exists, at least BurstFactor times the usual rate (0 = count alone).
	// BurstCount 0 switches attack-burst alerts off.
	BurstCount     int `json:"burst_count"`
	BurstWindowMin int `json:"burst_window_min"`
	BurstFactor    int `json:"burst_factor"`
	// ExceptionExpiryDays warns this many days before an exception expires
	// and when it has expired (0 = no such alerts; the dashboard still warns).
	ExceptionExpiryDays int `json:"exception_expiry_days"`
	// CooldownMin is the minimum gap between two alerts with the same key.
	CooldownMin int `json:"cooldown_min"`
	// EngineHealth fires when the engine reports not ok (and once when it recovers).
	EngineHealth bool `json:"engine_health"`
	// FalseBlocks warns when a block looks like a mistake: the same rule as
	// the Overview's "flagged requests" (own network, or the same request
	// from several clients over at least a day). On by default; files from
	// before the setting get it on as well (config parses over Defaults).
	FalseBlocks bool `json:"false_blocks"`
	// Report sends a summary to the same receivers on a schedule.
	Report ReportSettings `json:"report"`
	// SMTP is the mail server of the e-mail receivers (absent without one).
	SMTP SMTP `json:"smtp,omitzero"`
}

// DefaultExceptionExpiryDays is the warning time of a fresh install, and
// what the dashboard uses while the alert is switched off.
const DefaultExceptionExpiryDays = 14

// ExpiryWarnDays is how long before its expiry an exception counts as
// "expires soon" everywhere (dashboard, reports, alerts).
func (s Settings) ExpiryWarnDays() int {
	if s.ExceptionExpiryDays > 0 {
		return s.ExceptionExpiryDays
	}
	return DefaultExceptionExpiryDays
}

// ReportSettings: weekly on Monday 07:00 (the 7 days before), monthly on the
// 1st at 07:00 (the month before), local time of the Zoraxy host. Both go to
// every receiver, also while alerts are off.
type ReportSettings struct {
	Weekly  bool `json:"weekly"`
	Monthly bool `json:"monthly"`
	// ShortIPs shows 203.0.113.0/24 instead of 203.0.113.7 (2001:db8::/48 for IPv6).
	ShortIPs bool `json:"short_ips"`
}

// Sink is one receiver. Format "json" posts the Alert as JSON; "text" posts
// {"text": "..."} as Mattermost and Slack incoming webhooks expect; "email"
// sends a mail to To through Settings.SMTP.
type Sink struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Format string `json:"format"`
	URL    string `json:"url"`
	// To lists the recipients of an e-mail receiver, comma separated.
	To string `json:"to,omitempty"`
	// Token is sent as "Authorization: Bearer <token>" when set (json sinks).
	Token string `json:"token,omitempty"`
	// Mention goes in front of warnings and critical alerts of a text
	// receiver ("@alice", "@channel"), so the chat notifies; reports and
	// notices stay silent.
	Mention string `json:"mention,omitempty"`
}

// Alert is the payload every sink receives (json sinks verbatim).
type Alert struct {
	LimitReport *LimitReport `json:"limit_report,omitempty"`
	Version     int          `json:"v"`
	Time        time.Time    `json:"time"`
	Source      string       `json:"source"`
	Key         string       `json:"key"`      // stable id of the condition, e.g. "burst", "engine", "exception:<id>"
	Severity    string       `json:"severity"` // "warning", "critical", "info"
	Title       string       `json:"title"`
	Message     string       `json:"message"`
	// Instance names the WAF that sent the alert (its host name); Link opens
	// the matching place on the plugin page (absent without a known address).
	Instance         string            `json:"instance,omitempty"`
	Link             string            `json:"link,omitempty"`
	Fields           map[string]string `json:"fields,omitempty"`
	InspectionLimits []InspectionLimit `json:"inspection_limits,omitempty"`
}

// Defaults are the fresh-install values: configured but disabled.
func Defaults() Settings {
	return Settings{LimitBlockDelivery: "first_then_summary", LimitAlertWindowMinutes: 15, LimitPartialAlerts: true, LearningLimitAlerts: true, BurstCount: 50, BurstWindowMin: 10, BurstFactor: 5, ExceptionExpiryDays: DefaultExceptionExpiryDays, CooldownMin: 30, EngineHealth: true, FalseBlocks: true}
}

var Formats = map[string]bool{"json": true, "text": true, "email": true}

// Validate rejects unusable settings; sinks need an https/http URL.
func (s Settings) Validate() error {
	if s.LimitBlockDelivery != "" && s.LimitBlockDelivery != "first_then_summary" && s.LimitBlockDelivery != "every_block" {
		return errors.New("alerts: limit_block_delivery must be first_then_summary or every_block")
	}
	if s.LimitAlertWindowMinutes != 0 && s.LimitAlertWindowMinutes != 5 && s.LimitAlertWindowMinutes != 15 && s.LimitAlertWindowMinutes != 60 {
		return errors.New("alerts: limit_alert_window_minutes must be 5, 15 or 60")
	}
	if s.BurstCount < 0 || s.BurstCount > 1_000_000 { // 0: no attack-burst alerts
		return errors.New("alerts: burst_count must be 0 (off) to 1000000")
	}
	if s.BurstWindowMin < 1 || s.BurstWindowMin > 1440 {
		return errors.New("alerts: burst_window_min must be 1..1440")
	}
	if s.BurstFactor < 0 || s.BurstFactor > 1000 {
		return errors.New("alerts: burst_factor must be 0..1000")
	}
	if s.ExceptionExpiryDays < 0 || s.ExceptionExpiryDays > 366 {
		return errors.New("alerts: exception_expiry_days must be 0..366")
	}
	if s.CooldownMin < 1 || s.CooldownMin > 10080 {
		return errors.New("alerts: cooldown_min must be 1..10080")
	}
	if len(s.Sinks) > 20 {
		return errors.New("alerts: at most 20 receivers")
	}
	seen := map[string]bool{}
	mailReceivers := false
	for _, k := range s.Sinks {
		switch {
		case k.ID == "" || len(k.ID) > 64 || seen[k.ID]:
			return errors.New("alerts: receiver id missing or duplicate")
		case len(k.Name) > 64:
			return errors.New("alerts: receiver name too long")
		case !Formats[k.Format]:
			return errors.New("alerts: receiver type must be json, text or email")
		case k.Format == "email":
			if k.URL != "" || k.Token != "" || k.Mention != "" {
				return errors.New("alerts: an e-mail receiver has addresses only")
			}
			if _, err := recipients(k.To); err != nil {
				return err
			}
			mailReceivers = true
		case k.To != "":
			return errors.New("alerts: only an e-mail receiver has addresses")
		case !(strings.HasPrefix(k.URL, "https://") || strings.HasPrefix(k.URL, "http://")) || len(k.URL) > 2048 || strings.ContainsAny(k.URL, " \r\n"):
			return errors.New("alerts: receiver URL must start with http:// or https://")
		case len(k.Token) > 512:
			return errors.New("alerts: receiver token too long")
		case len(k.Mention) > 64 || strings.ContainsAny(k.Mention, "\r\n"):
			return errors.New("alerts: receiver mention must be one line, at most 64 characters")
		}
		seen[k.ID] = true
	}
	// The mail server is checked whenever one is entered, and required by
	// the first e-mail receiver.
	if mailReceivers || s.SMTP != (SMTP{}) {
		if err := s.SMTP.validate(); err != nil {
			return err
		}
	}
	if s.Enabled && len(s.Sinks) == 0 {
		return errors.New("alerts: turned on without a receiver")
	}
	if (s.Report.Weekly || s.Report.Monthly) && len(s.Sinks) == 0 {
		return errors.New("alerts: a report needs a receiver")
	}
	return nil
}

// Clone copies the settings including the sink slice.
func (s Settings) Clone() Settings {
	s.Sinks = append([]Sink{}, s.Sinks...)
	return s
}

// Public strips tokens and the mail password for the UI.
func (s Settings) Public() Settings {
	s = s.Clone()
	for i := range s.Sinks {
		if s.Sinks[i].Token != "" {
			s.Sinks[i].Token = "stored"
		}
	}
	if s.SMTP.Password != "" {
		s.SMTP.Password = "stored"
	}
	return s
}

// Stats are the delivery counters shown in the UI.
type Stats struct {
	LimitWarning string
	LimitReports LimitReportStats
	Sent, Failed uint64
	LastError    string
	LastSentAt   time.Time
}

// Probe is what the notifier observes every tick (supplied by the service).
type Probe struct {
	EngineOK     bool
	EngineDetail string
	// Exceptions maps exception id → (label, expiry); exceptions that never
	// expire are not listed.
	Exceptions map[string]Expiring
	// KeepExpired: an expired exception stays in force (marked for review)
	// instead of its rule applying again.
	KeepExpired bool
	// UsualPerHour is the average attack rate of the complete days before
	// today (up to 7); UsualKnown is false before the first complete day.
	UsualPerHour float64
	UsualKnown   bool
	// Burst summarizes the attacks since a time; called only when a burst fires.
	Burst func(since time.Time) Burst
	// FalseBlocks are the blocked request patterns that look like a mistake
	// (filled only while alerts and false_blocks are on).
	FalseBlocks []FalseBlock
	// KeptLimit says whether the admin decided to keep every request of a
	// limit notice blocked: such a notice is dropped. It runs under the
	// notifier's lock and must only read memory. May be nil.
	KeptLimit func(LimitRow) bool
}

// Burst is what an attack-rate alert tells beyond the number: who, what,
// where, and whether anything got through. Never values from requests.
type Burst struct {
	Blocked, NotBlocked int // exact, from the counters
	Sampled             int // attack events the details below come from
	DistinctIPs         int
	IPs                 []Top    // up to 3, Key "203.0.113.7 (DE)"
	Types               []Top    // up to 3 attack types
	Targets             []Top    // up to 3, Key "host METHOD /path, field x"
	Passed              []string // hosts in learning or report only that let attacks through
}

type Top struct {
	Key   string
	Count int
}

type Expiring struct {
	Label     string
	ExpiresAt time.Time
}

// Notifier evaluates conditions and delivers alerts.
type Notifier struct {
	// Set once before use. Disk reads happen before the notifier lock; the
	// returned lookup must be memory-only so RecordLimit never waits for I/O.
	PrepareFieldBudgetNotice func() func(LimitRow) string
	fieldBudgetNotice        func(LimitRow) string
	source                   string
	now                      func() time.Time
	// Links: the plugin page address (empty: no links), this WAF's name and
	// the time zone alert times are shown in. Guarded by mu.
	linkBase string
	instance string
	loc      *time.Location
	client   *http.Client
	// mailRoots verifies the mail server's certificate (nil: system roots).
	mailRoots *x509.CertPool

	attacks atomic.Uint64 // incremented from the request path only
	blocked atomic.Uint64 // the attacks of them that were blocked

	tickMu               sync.Mutex // serializes automatic delivery, never held by Apply
	queue                alertJournal
	writeAlertState      func(string, []byte) error // nil: atomic filesystem writer; test fault injection
	queueErr             string
	reportStateUnhealthy bool // exposed independently of ordinary sink failures
	queueBlocked         bool // unreadable journal: never silently discard receipts
	deliveryCancel       context.CancelFunc
	settingsGeneration   uint64
	mu                   sync.Mutex
	settings             Settings
	failing              map[string]string // receiver ID → its last failure, until it accepts again
	lastSent             map[string]time.Time
	inspection           map[inspectionKey]uint64
	inspectionDropped    uint64
	outliers             *fieldOutlierState // bounded metadata; serviced by the service's alert loop
	// statePath keeps the exception warnings already sent across a restart
	// ("" = in memory only).
	statePath string
	samples   []sample // attack counter samples for the burst window
	engineOK  *bool    // nil until first probe
	// A running burst: when it started, the counter then, and whether an
	// alert went out (only then does its end get a notice).
	burstAt   time.Time
	burstFrom uint64
	burstSent bool
	// last tick that still met the burst condition, and the count then
	burstLastAt    time.Time
	burstLastCount uint64
	stats          Stats
	lastError      string
	smtp           SMTP // the mail server the failures in failing belong to
	falseBlocks    falseBlockState
}

type sample struct {
	at             time.Time
	count, blocked uint64
}

// expiredAlertWindow: how long after its expiry date an exception still
// triggers the "expired" alert (once).
const expiredAlertWindow = 7 * 24 * time.Hour

func New(source string, now func() time.Time) *Notifier {
	if now == nil {
		now = time.Now
	}
	return &Notifier{source: source, now: now, loc: time.Local, client: &http.Client{Timeout: 5 * time.Second}, lastSent: map[string]time.Time{}}
}

// Apply installs new settings (called under the service's apply lock).
func (n *Notifier) Apply(s Settings) {
	n.mu.Lock()
	defer n.mu.Unlock()
	old := n.settings.Sinks
	n.settingsGeneration++
	if n.deliveryCancel != nil {
		n.deliveryCancel()
	}
	n.settings = s.Clone()
	if !s.Enabled {
		clear(n.inspection)
		n.inspectionDropped = 0
	}
	n.reconcileQueueLocked(s)
	// A removed or re-addressed receiver no longer carries its old failure.
	for id := range n.failing {
		i := slices.IndexFunc(s.Sinks, func(k Sink) bool { return k.ID == id })
		j := slices.IndexFunc(old, func(k Sink) bool { return k.ID == id })
		if i < 0 || j < 0 || s.Sinks[i].URL != old[j].URL || s.Sinks[i].Token != old[j].Token || s.Sinks[i].Format != old[j].Format || s.Sinks[i].To != old[j].To ||
			s.Sinks[i].Format == "email" && s.SMTP != n.smtp {
			delete(n.failing, id)
		}
	}
	n.smtp = s.SMTP
	n.stats.LastError = n.lastFailure()
	n.falseBlocks.apply(s.Enabled && s.FalseBlocks, n.now())
}

// Remember loads the bounded delivery journal, including legacy expiry receipts.
func (n *Notifier) Remember(path string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.rememberAlertsLocked(path)
}

// lastFailure: the failure of a receiver that has not accepted anything
// since, so one working receiver never hides a broken one (caller holds mu).
func (n *Notifier) lastFailure() string {
	ids := slices.Sorted(maps.Keys(n.failing))
	if len(ids) == 0 {
		return ""
	}
	return n.failing[ids[0]]
}

// RecordAttack is the only request-path call: one or two atomic adds.
func (n *Notifier) RecordAttack(blocked bool) {
	n.attacks.Add(1)
	if blocked {
		n.blocked.Add(1)
	}
}

// SetReportStateHealthy exposes scheduled-journal health through the existing
// delivery status without carrying filesystem, payload or credential details.
func (n *Notifier) SetReportStateHealthy(healthy bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.reportStateUnhealthy = !healthy
}

// Stats returns delivery counters.
func (n *Notifier) Stats() Stats {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.stats
	st.LimitWarning = n.settings.LimitReportWarning()
	if l := n.queue.Limits; l != nil {
		st.LimitReports = LimitReportStats{l.Recorded, l.Queued, l.Recorded - l.Queued}
	}
	st.LastError = strings.TrimSpace(n.queueErr + " " + n.queue.Notice + " " + st.LastError)
	if n.reportStateUnhealthy {
		st.LastError = strings.TrimSpace("Scheduled report delivery state unavailable; automatic reports paused. " + st.LastError)
	}
	pending := 0
	for _, e := range n.queue.Entries {
		for _, status := range e.Targets {
			if status == deliveryPending {
				pending++
			}
			if status == deliveryUnknown {
				st.LastError = strings.TrimSpace("Delivery unknown: an unconfirmed attempt may have been accepted; retry may duplicate it. " + st.LastError)
				return st
			}
		}
	}
	if pending > 0 {
		st.LastError = strings.TrimSpace(fmt.Sprintf("Alert delivery pending for %d destinations. ", pending) + st.LastError)
	}
	return st
}

// Tick evaluates all conditions once; the service calls it periodically.
func (n *Notifier) Tick(ctx context.Context, p Probe) {
	n.tickMu.Lock()
	defer n.tickMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	var budgetNotice func(LimitRow) string
	if n.PrepareFieldBudgetNotice != nil {
		budgetNotice = n.PrepareFieldBudgetNotice()
	}
	n.mu.Lock()
	n.fieldBudgetNotice = budgetNotice
	s := n.settings
	now := n.now()
	lk := n.linkerLocked()
	blocked := n.blocked.Load() // before attacks: blocked never exceeds attacks
	total := n.attacks.Load()
	n.samples = append(n.samples, sample{at: now, count: total, blocked: blocked})
	window := time.Duration(s.BurstWindowMin) * time.Minute
	// Keep the newest sample that is at least one window old as the baseline.
	for len(n.samples) > 1 && now.Sub(n.samples[1].at) >= window {
		n.samples = n.samples[1:]
	}
	var pending []Alert
	if s.Enabled {
		pending = append(pending, n.inspectionAlert(now)...)
		delta := total - n.samples[0].count
		usual := p.UsualPerHour * float64(s.BurstWindowMin) / 60
		over := s.BurstCount > 0 && delta >= uint64(s.BurstCount) && n.samples[0].at != now &&
			(s.BurstFactor == 0 || !p.UsualKnown || float64(delta) >= float64(s.BurstFactor)*usual)
		switch {
		case over:
			if n.burstAt.IsZero() {
				n.burstAt, n.burstFrom = n.samples[0].at, n.samples[0].count
			}
			n.burstLastAt, n.burstLastCount = now, total
			// The details are gathered only when the alert may go out.
			if last, seen := n.lastSent["burst"]; !seen || now.Sub(last) >= time.Duration(s.CooldownMin)*time.Minute {
				var b Burst
				if p.Burst != nil {
					b = p.Burst(now.Add(-window))
				}
				// Exact counts from the counters; the details come from the
				// events still in memory, which may be fewer. A sample taken
				// between the two counter updates can be one off: clamp.
				b.Blocked = min(int(blocked-n.samples[0].blocked), int(delta))
				b.NotBlocked = int(delta) - b.Blocked
				pending = append(pending, n.withLink(burstAlert(delta, s.BurstWindowMin, usual, p.UsualKnown, b),
					lk.eventsURL(url.Values{"since": {now.Add(-window).UTC().Truncate(time.Second).Format(time.RFC3339)}, "until": {now.UTC().Add(time.Second).Truncate(time.Second).Format(time.RFC3339)}})))
			}
		case !n.burstAt.IsZero() && now.Sub(n.burstLastAt) >= window:
			// A whole window without the burst condition: the burst is over.
			if n.burstSent {
				attacks := uint64(0)
				if n.burstLastCount > n.burstFrom {
					attacks = n.burstLastCount - n.burstFrom
				}
				pending = append(pending, Alert{Key: "burst-end", Severity: "info", Title: "Attack rate back to usual",
					Message: fmt.Sprintf("The burst lasted about %s with %d attacks.", humanDuration(max(n.burstLastAt.Sub(n.burstAt), time.Minute)), attacks),
					Fields:  map[string]string{"attacks": fmt.Sprint(attacks), "started": n.burstAt.UTC().Format(time.RFC3339)}})
			}
			n.burstAt, n.burstSent = time.Time{}, false
		}
		if s.FalseBlocks {
			pending = append(pending, n.falseBlockAlertsLocked(now, p.FalseBlocks, s)...)
		}
		if s.EngineHealth {
			if n.engineOK == nil || *n.engineOK != p.EngineOK {
				if n.engineOK != nil || !p.EngineOK { // first probe only alerts when unhealthy
					if p.EngineOK {
						pending = append(pending, Alert{Key: "engine", Severity: "info", Title: "Engine recovered", Message: "The inspection engine is healthy again."})
					} else {
						pending = append(pending, Alert{Key: "engine", Severity: "critical", Title: "Engine unhealthy", Message: "The inspection engine reports a problem: " + p.EngineDetail, Fields: map[string]string{"detail": p.EngineDetail}})
					}
				}
			}
		}
		if s.ExceptionExpiryDays > 0 {
			ids := make([]string, 0, len(p.Exceptions))
			for id := range p.Exceptions {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				e := p.Exceptions[id]
				left, at := e.ExpiresAt.Sub(now), e.ExpiresAt.UTC().Format(time.RFC3339)
				fields := map[string]string{"exception": id, "expires_at": at, "after_expiry": "rule applies again"}
				if p.KeepExpired {
					fields["after_expiry"] = "keeps applying"
				}
				switch {
				case left > 0 && left <= time.Duration(s.ExceptionExpiryDays)*24*time.Hour:
					// Once when it enters the window and once on its last day;
					// an extended exception warns again before its new date.
					key := "exception:" + id + "@" + at
					if left <= 24*time.Hour && s.ExceptionExpiryDays > 1 {
						key += ":last-day"
					}
					after := "the rule applies again afterwards."
					if p.KeepExpired {
						after = "it keeps applying afterwards and is marked for review."
					}
					pending = append(pending, Alert{Key: key, Severity: "warning", Title: "Exception expires soon",
						Message: fmt.Sprintf("%s expires in %s; %s", e.Label, humanDuration(left), after), Fields: fields, Link: lk.tabURL("exceptions")})
				case left <= 0 && -left <= expiredAlertWindow:
					// Once when the date has passed. Older ones stay on the
					// dashboard only, so a restart months later sends nothing.
					msg := "%s has expired: the rule applies again. Extend the exception if it is still needed."
					if p.KeepExpired {
						msg = "%s has passed its expiry date and still applies. Review it: extend it, let it never expire, or remove it."
					}
					pending = append(pending, Alert{Key: "exception:" + id + "@" + at + ":expired", Severity: "warning", Title: "Exception expired",
						Message: fmt.Sprintf(msg, e.Label), Fields: fields, Link: lk.tabURL("exceptions")})
				}
			}
		}
	}
	// The last state is kept only while health alerts are on: turned on
	// later, an existing problem then alerts like a first probe.
	n.engineOK = nil
	if s.Enabled && s.EngineHealth {
		ok := p.EngineOK
		n.engineOK = &ok
	}
	// Every alert opens the page; the specific ones were set above.
	for i := range pending {
		if pending[i].Link == "" {
			pending[i].Link = lk.tabURL("overview")
		}
	}
	// Queue immutable events and retry only their unconfirmed destinations.
	n.queueAlertsLocked(pending, s, now)
	n.commitFalseBlocksLocked(now)
	n.dropKeptLimitsLocked(p.KeptLimit)
	n.stageLimitReportsLocked(now)
	n.mu.Unlock()
	n.drainAlerts(ctx, now)
}

// Test sends one informational alert to every configured sink immediately.
func (n *Notifier) Test(ctx context.Context) error {
	n.mu.Lock()
	s := n.settings.Clone()
	lk := n.linkerLocked()
	n.mu.Unlock()
	_, err := n.deliverTargets(ctx, s, Alert{Key: "test", Severity: "info", Title: "Test alert", Message: "Zoraxy WAF alerting works. This message was sent manually from the plugin UI.", Link: lk.tabURL("overview")}, nil, nil, nil, nil)
	return err
}

// Report sends a report to every configured receiver: text receivers get the
// Markdown, JSON receivers an Alert with key "report" and the figures in Fields.
// ReportTo is the legacy sink-ID API: it counts a partially delivered mail
// receiver as sent. Call ReportToTargets for precise per-address retries (used
// by scheduled reports and the manual report endpoint). Existing callers and
// ordinary alerts retain their original best-effort, sink-wide behaviour.
func (n *Notifier) ReportTo(ctx context.Context, title, markdown string, fields map[string]string, skip func(id string) bool) (sent []string, err error) {
	n.mu.Lock()
	var sinks []Sink
	for _, k := range n.settings.Sinks {
		if !skip(k.ID) {
			sinks = append(sinks, k)
		}
	}
	n.mu.Unlock()
	for _, k := range sinks {
		// A mailbox that got the report at some of its addresses has it: a
		// retry would repeat it there.
		if got, e := n.deliver(ctx, []Sink{k}, Alert{Key: "report", Severity: "info", Title: title, Message: markdown, Fields: fields}); e != nil {
			err = e
			if got == 0 {
				continue
			}
		}
		sent = append(sent, k.ID)
	}
	return sent, err
}

// SinkIDs lists the configured receivers.
func (n *Notifier) SinkIDs() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]string, len(n.settings.Sinks))
	for i, k := range n.settings.Sinks {
		out[i] = k.ID
	}
	return out
}

func (n *Notifier) Report(ctx context.Context, title, markdown string, fields map[string]string) error {
	_, err := n.ReportToTargets(ctx, title, markdown, fields, nil, nil)
	return err
}

// deliver posts to every sink. It returns how many accepted the alert and
// the last failure.
func (n *Notifier) deliver(ctx context.Context, sinks []Sink, a Alert) (sent int, failed error) {
	a.Version, a.Time, a.Source = 1, n.now().UTC(), n.source
	n.mu.Lock()
	server := n.settings.SMTP
	if a.Instance == "" {
		a.Instance = n.instance
	}
	n.mu.Unlock()
	for _, k := range sinks {
		var err error
		if k.Format == "email" {
			err = sendMail(ctx, server, k.To, a, n.mailRoots)
		} else {
			err = n.post(ctx, k, a)
		}
		n.mu.Lock()
		// The receiver may have been removed or re-addressed while the
		// request ran: its result then belongs to nobody.
		current := slices.ContainsFunc(n.settings.Sinks, func(x Sink) bool {
			return x.ID == k.ID && x.URL == k.URL && x.Token == k.Token && x.Format == k.Format && x.To == k.To
		}) && (k.Format != "email" || n.settings.SMTP == server)
		// Some addresses of a mailbox refused: delivered, and the refusal
		// stays visible in the delivery status.
		var partial *partialDelivery
		if errors.As(err, &partial) {
			sent++
			n.stats.Sent++
			n.stats.LastSentAt = n.now()
		}
		if err != nil && !current {
			if partial == nil {
				n.stats.Failed++
			}
			n.mu.Unlock()
			failed = fmt.Errorf("%s: %v", k.Name, err)
			continue
		}
		if err != nil {
			if partial == nil {
				n.stats.Failed++
			}
			name := k.Name
			if name == "" {
				name = "receiver " + k.ID
			}
			msg := fmt.Sprintf("%s: %v", name, err)
			if n.failing == nil {
				n.failing = map[string]string{}
			}
			n.failing[k.ID] = msg
			failed = errors.New(msg)
		} else {
			sent++
			n.stats.Sent++
			n.stats.LastSentAt = n.now()
			delete(n.failing, k.ID)
		}
		if failed != nil {
			n.stats.LastError = failed.Error() // the newest failure first
		} else {
			n.stats.LastError = n.lastFailure()
		}
		n.mu.Unlock()
	}
	return sent, failed
}

func (n *Notifier) post(ctx context.Context, k Sink, a Alert) error {
	var body []byte
	switch k.Format {
	case "text":
		text := fmt.Sprintf("**%s – %s** (%s)\n%s", a.origin(), a.Title, a.Severity, a.withLinkLine())
		if a.Key == "report" {
			text = fmt.Sprintf("#### %s – %s\n%s", a.origin(), a.Title, a.withLinkLine())
		} else if k.Mention != "" && (a.Severity == "critical" || a.Severity == "warning") {
			text = k.Mention + " " + text
		}
		body, _ = json.Marshal(map[string]string{"text": text})
	default:
		body, _ = json.Marshal(a)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", k.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "zoraxy-waf-alerts/1")
	if k.Token != "" && k.Format == "json" { // chat webhooks carry their key in the URL
		req.Header.Set("Authorization", "Bearer "+k.Token)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("receiver answered %d", resp.StatusCode)
	}
	return nil
}

func humanDuration(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	default:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	}
}

// burstAlert words an attack-rate alert: the number against the usual rate,
// what got through, who and what, and what to do.
func burstAlert(attacks uint64, windowMin int, usual float64, known bool, b Burst) Alert {
	title := "Attack burst"
	head := fmt.Sprintf("%d attacks in the last %d minutes", attacks, windowMin)
	switch {
	case known && usual >= 0.5 && float64(attacks) > usual:
		title = "Attack rate higher than usual"
		head += fmt.Sprintf(", usually about %.0f (%.0f× as many)", usual, float64(attacks)/usual)
	case known && usual >= 0.5:
		head += fmt.Sprintf(", usually about %.0f", usual) // count alone (factor 0): not above the usual rate
	case known:
		title = "Attack rate higher than usual"
		head += ", usually almost none"
	}
	lines := []string{head + "."}
	l := fmt.Sprintf("Blocked %d · not blocked %d", b.Blocked, b.NotBlocked)
	if len(b.Passed) > 0 {
		passed := make([]string, len(b.Passed))
		for i, h := range b.Passed {
			passed[i] = Code(h)
		}
		l += " (reached the app on " + strings.Join(passed, ", ") + ": learning or report only)"
	}
	lines = append(lines, l+".")
	if b.Sampled > 0 {
		if uint64(b.Sampled) < attacks {
			lines = append(lines, fmt.Sprintf("Details from the latest %d attacks still in the event list:", b.Sampled))
		}
		if t := tops(b.IPs, true); t != "" {
			if more := b.DistinctIPs - len(b.IPs); more == 1 {
				t += " · 1 more IP"
			} else if more > 1 {
				t += fmt.Sprintf(" · %d more IPs", more)
			}
			lines = append(lines, "Sources: "+t)
		}
		if t := tops(b.Types, false); t != "" {
			lines = append(lines, "Attack types: "+t)
		}
		if t := tops(b.Targets, true); t != "" {
			lines = append(lines, "Targets: "+t)
		}
	}
	var todo string
	switch {
	case b.NotBlocked > 0:
		todo = "Attacks reached hosts that only learn or report: check them in Events and let these hosts block once their open decisions are made."
	case len(b.IPs) > 0 && b.IPs[0].Count*2 >= b.Sampled && uint64(b.Sampled)*2 >= attacks:
		todo = "All blocked. One IP causes most of it: if it goes on, block it in Zoraxy (Access Control)."
	case len(b.IPs) > 0 && b.IPs[0].Count*2 >= b.Sampled:
		todo = fmt.Sprintf("All blocked. Among the latest %d attacks one IP causes most of them: if it goes on, block it in Zoraxy (Access Control).", b.Sampled)
	default:
		todo = "All blocked, nothing to do."
	}
	lines = append(lines, "To do: "+todo)
	f := map[string]string{"attacks": fmt.Sprint(attacks), "window_min": fmt.Sprint(windowMin), "blocked": fmt.Sprint(b.Blocked), "not_blocked": fmt.Sprint(b.NotBlocked), "distinct_ips": fmt.Sprint(b.DistinctIPs)}
	if known {
		f["usual"] = fmt.Sprintf("%.1f", usual)
	}
	if len(b.IPs) > 0 {
		f["top_ip"], f["top_ip_attacks"] = b.IPs[0].Key, fmt.Sprint(b.IPs[0].Count)
	}
	if len(b.Targets) > 0 {
		f["top_target"] = b.Targets[0].Key
	}
	return Alert{Key: "burst", Severity: "critical", Title: title, Message: strings.Join(lines, "\n"), Fields: f}
}

// tops lists keys with counts; fromRequest keys (IPs, paths) are shown as code.
func tops(t []Top, fromRequest bool) string {
	out := make([]string, len(t))
	for i, x := range t {
		k := x.Key
		if fromRequest {
			k = ipCode(k)
		}
		out[i] = fmt.Sprintf("%s %d", k, x.Count)
	}
	return strings.Join(out, " · ")
}

var nameOf atomic.Pointer[func(string) string]

// SetNames lets messages add the host name of an own-network client IP
// (nil: names off). The function must not wait for a lookup.
func SetNames(f func(string) string) {
	if f == nil {
		nameOf.Store(nil)
		return
	}
	nameOf.Store(&f)
}

// ipCode is Code, plus the host name when the value is an IP that has one:
// `10.0.0.41` (`nas.home.arpa`).
func ipCode(s string) string {
	c := Code(s)
	if f := nameOf.Load(); f != nil {
		if _, err := netip.ParseAddr(s); err == nil {
			if n := (*f)(s); n != "" {
				c += " (" + Code(n) + ")"
			}
		}
	}
	return c
}

// Code shows a value from a request (path, host, IP) as inline code: chat
// apps then neither mention (@all) nor format it. Backticks and control
// characters are dropped, the length is capped.
func Code(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '`' || r < 0x20 || r == 0x7f || r == 0x2028 || r == 0x2029 || r >= 0x80 && r < 0xa0 {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 100 {
		s = string(r[:100]) + "…"
	}
	return "`" + s + "`"
}
