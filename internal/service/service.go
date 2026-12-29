// Package service owns configuration snapshots and the core-facing inspection API.
package service

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"zoraxy-waf-plugin/internal/admission"
	"zoraxy-waf-plugin/internal/alerts"

	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/crsplugins"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/engine/coraza"
	"zoraxy-waf-plugin/internal/engine/crowdsec"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/history"
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/limitstats"
	"zoraxy-waf-plugin/internal/names"
	"zoraxy-waf-plugin/internal/profiles"
	"zoraxy-waf-plugin/internal/tally"
	"zoraxy-waf-plugin/internal/wire"
)

type Options struct {
	BeforeLimitPreview func() // optional synchronization hook for preview concurrency tests
	// InspectionNow is the monotonic elapsed-time clock, independent of the
	// business/audit clock Now. Tests may freeze/advance it without widening
	// any production context deadline.
	InspectionNow func() time.Time
	// Community is operator configuration, not part of the browser-writable WAF config.
	Community          *community.OperatorSettings
	CommunityTransport http.RoundTripper
	DataDir            string
	Now                func() time.Time
	Build              func(config.Config) (engine.Engine, error)
	// SetGCPercent replaces runtime/debug.SetGCPercent in tests.
	SetGCPercent func(int) int
	// MaintenanceEvery is the interval of route refresh, learning check and
	// learning save (0: one minute, negative: off, for tests with a clock).
	MaintenanceEvery time.Duration
	// Names shows host names for own-network addresses and the addresses
	// of upstream names (nil: none, as in most tests).
	Names *names.Cache
}
type Stats struct {
	Capacity                                                                                               any      `json:"capacity_harness,omitempty"`
	QoS                                                                                                    QoSStats `json:"qos"`
	Inspected, Allowed, WouldBlock, Blocked, Oversize, Errors, Saturated, Skipped, BadRequests, ClientLeft uint64
	LatencyP95MS                                                                                           float64
	ClientIPCorrected                                                                                      uint64
}
type Health struct {
	EngineName string
	Engine     engine.Health
	Revision   uint64
	// HistoryErrors is the number of configuration saves whose audit-trail
	// line could not be written (the save itself succeeded).
	HistoryErrors uint64
	// BodiesMissing counts requests with a body that Zoraxy sent without it
	// (a Zoraxy without dynamic_capture_sniff_body_kb).
	BodiesMissing uint64
	// ZoraxyBodyKB is set when Zoraxy sends less of the body than a host is
	// set to inspect: it read the body size at its start, before a change.
	ZoraxyBodyKB int
}
type snapshot struct {
	cfg            config.Config
	engine         engine.Engine
	ruleSet        string // engine.Health().RuleSet, fixed per engine
	refs           int
	retired        bool
	countedRetired bool
}

func newSnapshot(c config.Config, e engine.Engine) *snapshot {
	s := &snapshot{cfg: c, engine: e}
	if e != nil {
		s.ruleSet = e.Health().RuleSet
	}
	return s
}

type Service struct {
	// falseBlocks lists the possible false blocks for the alert; installed
	// by the admin UI, which owns the rule ("flagged requests").
	falseBlocks atomic.Pointer[func() []alerts.FalseBlock]
	// keptLimit answers whether the admin keeps all requests of a limit
	// notice blocked; installed by the admin UI like falseBlocks.
	keptLimit   atomic.Pointer[func() func(alerts.LimitRow) bool]
	alertLink   alertLinkStore
	meter       deviceMeter
	capacity    capacityCounters
	budgetCache budgetEvidenceCache
	community   *community.Client
	applyMu     sync.Mutex
	inflight    sync.WaitGroup
	mu          sync.Mutex
	previous    *config.Config // exact pre-save state, under applyMu (includes unversioned imports)
	current     *snapshot
	closed      bool
	retiring    int // at most one old snapshot while its requests finish
	stats       Stats
	latencies   []float64
	nextLatency int
	ev          *events.Store
	hist        *history.Store
	tally       *tally.Store
	geo         countries
	qos         *admission.Controller // process-wide, survives configuration apply
	qosMetrics  qosMetrics
	histDone    chan struct{}
	stopOnce    sync.Once
	loops       sync.WaitGroup // background loops; Close waits for them
	opts        Options
	loadError   string
	// historyErrors counts failed audit-trail writes (surfaced in Health).
	historyErrors atomic.Uint64
	// bodiesMissing and zoraxyBodyKB feed Health.BodiesMissing / ZoraxyBodyKB.
	bodiesMissing atomic.Uint64
	zoraxyBodyKB  atomic.Int64
	notifier      *alerts.Notifier
	alertCtx      context.Context
	alertCancel   context.CancelFunc
	gc            *gcControl
	learn         *learning.Store
	limits        *limitstats.Store
	limitsSince   time.Time
	routes        routeCache
}

func build(c config.Config) (engine.Engine, error) {
	if c.Engine == config.EngineCrowdSec {
		return crowdsec.New(crowdsec.Config{URL: c.CrowdSec.URL, APIKey: c.CrowdSec.APIKey, Timeout: time.Duration(c.CrowdSec.TimeoutMS) * time.Millisecond})
	}
	pluginHosts := map[string][]string{}
	for host, h := range c.Hosts {
		for _, ap := range h.Profiles {
			p, ok := profiles.Get(ap.ID)
			if ok && p.CRSPlugin != "" && ap.PluginCommit == crsplugins.Commit(p.CRSPlugin) {
				pluginHosts[p.CRSPlugin] = append(pluginHosts[p.CRSPlugin], host)
			}
		}
	}
	return coraza.NewWithConfigurations(c.FieldConfigurations(), c.Coraza.AnomalyThreshold, pluginHosts)
}
func New(o Options) (*Service, error) {
	if o.InspectionNow == nil {
		o.InspectionNow = time.Now
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Build == nil {
		o.Build = build
	}
	c, err := config.Load(filepath.Join(o.DataDir, "config.json"))
	loadError := ""
	if err != nil {
		c = config.Default()
		if !errors.Is(err, os.ErrNotExist) {
			loadError = "Stored configuration is invalid; inspection is off. Review and explicitly save configuration."
		}
	}
	e, err := o.Build(c)
	if err != nil {
		return nil, err
	}
	gc := processGC
	if o.SetGCPercent != nil {
		gc = newGCControl(o.SetGCPercent)
	}
	gc.apply(c.GCTarget)
	s := &Service{opts: o, gc: gc, current: newSnapshot(c, e), loadError: loadError, ev: events.NewStore(o.DataDir, c.Events.RingSize, c.Events.MaxFileKB*1024, c.Events.MaxFiles), hist: history.New(o.DataDir, o.Now), tally: tally.New(o.DataDir, time.Local), histDone: make(chan struct{}), learn: learning.Open(o.DataDir), limits: limitstats.New(), limitsSince: o.Now()}
	total, heavy := c.QoSLimits(runtime.GOMAXPROCS(0))
	s.qos = admission.NewWithClock(admission.Limits{Total: total, Heavy: heavy}, o.InspectionNow)
	s.sortStored()
	// The notifier exists before any loop can apply a configuration.
	s.alertCtx, s.alertCancel = context.WithCancel(context.Background())
	s.notifier = alerts.New("Zoraxy WAF", s.opts.Now)
	if o.Names != nil {
		alerts.SetNames(o.Names.Name)
	}
	s.notifier.PrepareFieldBudgetNotice = s.prepareFieldBudgetNotice
	s.openAlertLink()
	if o.DataDir != "" {
		s.notifier.Remember(filepath.Join(o.DataDir, "alerts-state.json"))
	}
	s.notifier.Apply(s.current.cfg.Alerts)
	s.loop(func() { s.hist.Run(s.histDone, time.Minute) })
	s.loop(func() { s.tally.Run(s.histDone, time.Minute) })
	if o.MaintenanceEvery >= 0 {
		s.loop(s.maintenanceLoop)
	}
	s.loop(s.alertLoop)
	operator := o.Community
	if operator == nil && o.DataDir != "" {
		var err error
		operator, err = community.ReadOperator(filepath.Join(o.DataDir, "community-operator.json"))
		if err != nil {
			operator = &community.OperatorSettings{}
		} // fail closed, never reset state
	}
	s.community = community.OpenClient(filepath.Join(o.DataDir, "community"), operator, o.CommunityTransport)
	return s, nil
}
func (s *Service) acquire() *snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	p := s.current
	p.refs++
	s.inflight.Add(1)
	return p
}
func (s *Service) release(p *snapshot) {
	defer s.inflight.Done()
	s.mu.Lock()
	p.refs--
	closeIt := p.retired && p.refs == 0
	s.mu.Unlock()
	if closeIt {
		p.engine.Close()
		if p.countedRetired {
			s.mu.Lock()
			s.retiring--
			s.mu.Unlock()
		}
	}
}
func (s *Service) loop(f func()) {
	s.loops.Add(1)
	go func() { defer s.loops.Done(); f() }()
}

func (s *Service) Close() {
	if s.community != nil {
		s.community.Close()
	}
	// Background loops stop first: none of them touches the engine, the
	// event store or a store file after this. They may wait for applyMu,
	// so it is taken only once they are gone.
	s.stopOnce.Do(func() { s.alertCancel(); close(s.histDone) })
	s.loops.Wait()
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	p := s.current
	p.retired = true
	closeIt := p.refs == 0
	s.mu.Unlock()
	if closeIt {
		p.engine.Close()
	}
	s.inflight.Wait()
	s.flushQoS(true)
	_ = s.notifier.FlushLimitReports()
	s.ev.Close()
	s.hist.Flush()
	s.tally.Flush()
	s.learn.Flush()
}
func (s *Service) Apply(mutate func(*config.Config) error) (config.Config, error) {
	return s.ApplyNote("", mutate)
}

// Beginnings of the notes the report sums up per kind of change; a host
// follows.
const (
	NoteLearned = "Learning finished for "
	NoteProfile = "Applied reviewed service profile to "
)

// ApplyNote is Apply with a note in the change history, for changes the
// plugin makes itself (activation, learning finished).
func (s *Service) ApplyNote(note string, mutate func(*config.Config) error) (config.Config, error) {
	return s.apply(note, learnReset{}, mutate)
}

// learnReset names learning records to clear as part of a save: all of
// them (activation) or some hosts (restart). Hosts entering learning are
// reset in any case.
type learnReset struct {
	all   bool
	hosts []string
}

func (s *Service) apply(note string, reset learnReset, mutate func(*config.Config) error) (config.Config, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return config.Config{}, errors.New("service closed")
	}
	if s.retiring != 0 {
		s.mu.Unlock()
		return config.Config{}, ErrSnapshotBusy
	}
	c := s.current.cfg.Clone()
	before := s.current.cfg.Clone()
	previousExceptions := append([]config.Exception{}, c.Exceptions...)
	s.mu.Unlock()
	if err := mutate(&c); err != nil {
		return config.Config{}, err
	}
	c = config.WithPathSyntax(c)
	if err := profileOverlap(before, c); err != nil {
		return config.Config{}, err
	}
	c.Revision++
	if err := c.Validate(); err != nil {
		return config.Config{}, err
	}
	e, err := s.opts.Build(c)
	if err != nil {
		return config.Config{}, err
	}
	if !e.Capabilities().RuleExclusions {
		for _, ex := range c.Exceptions {
			known := false
			for _, previous := range previousExceptions {
				a, b := ex, previous
				// Round(0) drops a monotonic clock reading: same instant, same value.
				a.CreatedAt, b.CreatedAt = a.CreatedAt.UTC().Round(0), b.CreatedAt.UTC().Round(0)
				a.ExpiresAt, b.ExpiresAt = a.ExpiresAt.UTC().Round(0), b.ExpiresAt.UTC().Round(0)
				if a == b {
					known = true
					break
				}
			}
			if !known {
				e.Close()
				return config.Config{}, engine.ErrUnsupported
			}
		}
	}
	// The change is valid and its engine is built. Clear learning records
	// first and persist that, then save the configuration: a crash in
	// between leaves a fresh learning period with the old mode (it learns
	// longer), never the new mode with an old, expired period.
	undo, err := s.resetLearning(before, c, reset)
	if err != nil {
		e.Close()
		return config.Config{}, err
	}
	if err = config.Save(filepath.Join(s.opts.DataDir, "config.json"), c); err != nil {
		undo()
		e.Close()
		return config.Config{}, err
	}
	// The change history is an audit trail, never a gate: the configuration is
	// already saved, so a history write error is logged and the save succeeds.
	if herr := config.AppendHistory(s.opts.DataDir, config.HistoryEntry{Time: s.opts.Now().UTC(), Revision: c.Revision, Changes: config.Diff(before, c), Note: note, Snapshot: c.Clone()}); herr != nil {
		s.historyErrors.Add(1)
	}
	s.mu.Lock()
	old := s.current
	old.retired = true
	closeIt := old.refs == 0
	if !closeIt {
		old.countedRetired = true
		s.retiring++
	}
	total, heavy := c.QoSLimits(runtime.GOMAXPROCS(0))
	s.qos.Resize(admission.Limits{Total: total, Heavy: heavy})
	s.previous = &before
	s.current = newSnapshot(c.Clone(), e)
	s.loadError = ""
	s.mu.Unlock()
	s.stopOldMeasurement(before.Revision, time.Duration(before.BodyTimeoutMS)*time.Millisecond)
	// Under applyMu, so concurrent saves apply GC targets in revision order.
	s.gc.apply(c.GCTarget)
	s.notifier.Apply(c.Alerts)
	if closeIt && old.engine != e {
		old.engine.Close()
	}
	return c.Clone(), nil
}
func (s *Service) Current() config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current.cfg.Clone()
}
func (s *Service) Events() *events.Store { return s.ev }

// Changes lists the newest saved revisions with what changed (audit trail).
func (s *Service) Changes(limit int) ([]config.PublicHistoryEntry, error) {
	return config.History(s.opts.DataDir, limit)
}

// Revert makes the configuration of an earlier revision current again. It
// is a normal save (new revision, validated, engine rebuilt), so the audit
// trail shows the rollback as its own entry.
var ErrUndoChanged = errors.New("Settings changed since this decision. Nothing was undone.")

func (s *Service) CanUndo(saved uint64) bool {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if saved == 0 || s.current.cfg.Revision != saved {
		return false
	}
	if s.previous != nil && s.previous.Revision == saved-1 {
		return true
	}
	_, err := config.Snapshot(s.opts.DataDir, saved-1)
	return err == nil
}

func (s *Service) RevertChecked(revision uint64, expected *uint64) (config.Config, error) {
	return s.Apply(func(c *config.Config) error {
		if expected != nil && (c.Revision != *expected || *expected == 0 || revision != *expected-1) {
			return ErrUndoChanged
		}
		var snap config.Config
		if expected != nil && s.previous != nil && s.previous.Revision == revision {
			snap = *s.previous
		} else {
			var err error
			snap, err = config.Snapshot(s.opts.DataDir, revision)
			if err != nil {
				return err
			}
		}
		rev, activated := c.Revision, c.Learning.ActivatedAt
		*c = snap.Clone()
		c.Revision = rev
		// Activation is a fact, not a setting: a rollback never brings the
		// setup dialog back. Revisions from before learning existed get the
		// default learning period.
		if expected == nil || snap.SetupRequired() {
			c.Learning.ActivatedAt = activated
		}
		if c.Learning.Days == 0 {
			c.Learning.Days = config.DefaultLearningDays
		}
		return nil
	})
}

// alertLoop evaluates alert conditions once a minute until Close.
func (s *Service) alertLoop() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-s.histDone:
			return
		case <-s.notifier.OutlierReady():
			s.notifier.FlushFieldOutliers(s.alertCtx)
		case <-t.C:
			s.refreshQoS()
			s.flushQoS(false)
			s.notifier.Tick(s.alertCtx, s.alertProbe())
			s.notifier.FlushFieldOutliers(s.alertCtx)
		}
	}
}

func (s *Service) alertProbe() alerts.Probe {
	h := s.Health()
	c := s.Current()
	p := alerts.Probe{EngineOK: h.Engine.OK, EngineDetail: h.Engine.Detail, Exceptions: map[string]alerts.Expiring{}, Burst: s.burstSummary}
	p.KeepExpired = c.ExpiredExceptions == config.ExpiredKeep
	for _, e := range c.Exceptions {
		if !e.NoExpiry { // nothing to warn about without a date
			p.Exceptions[e.ID] = alerts.Expiring{Label: exceptionLabel(e), ExpiresAt: e.ExpiresAt}
		}
	}
	for _, b := range c.PathBudgets {
		if expiry := b.Expiry(); !expiry.IsZero() {
			p.Exceptions["path-budget:"+b.ID] = alerts.Expiring{Label: "Partial inspection on " + b.Host + " " + b.Method + " " + config.ReadablePath(b.Path), ExpiresAt: expiry}
		}
	}
	// The usual rate: complete days before today, at most 7.
	if h := s.hist.Summary(time.Local); h.UsualDays > 0 {
		p.UsualKnown, p.UsualPerHour = true, h.UsualHits/24
	}
	// Built outside the notifier's lock: the list comes from the recent events.
	if c.Alerts.Enabled && c.Alerts.FalseBlocks {
		p.FalseBlocks = s.FalseBlocks()
	}
	if c.Alerts.Enabled {
		p.KeptLimit = s.KeptLimit()
	}
	return p
}

// SetFalseBlockSource installs the list of possible false blocks. The admin
// UI owns the rule (its "flagged requests"), so the alert and the Overview
// can never disagree about what looks like a mistake.
func (s *Service) SetFalseBlockSource(f func() []alerts.FalseBlock) { s.falseBlocks.Store(&f) }

// FalseBlocks lists the blocked request patterns that look like a mistake
// (none before the admin UI installed its source).
func (s *Service) FalseBlocks() []alerts.FalseBlock {
	if f := s.falseBlocks.Load(); f != nil && *f != nil {
		return (*f)()
	}
	return nil
}

// SetKeptLimitSource installs the lookup of the admin's "Keep blocking"
// decisions for limit notices.
func (s *Service) SetKeptLimitSource(f func() func(alerts.LimitRow) bool) { s.keptLimit.Store(&f) }

// KeptLimit returns the lookup for this moment; nil without any decision.
func (s *Service) KeptLimit() func(alerts.LimitRow) bool {
	if f := s.keptLimit.Load(); f != nil && *f != nil {
		return (*f)()
	}
	return nil
}

// burstSummary condenses the attack events since a time for an attack-rate
// alert: counts, top sources, attack types and targets (path and field name,
// never values), and the hosts that let attacks through.
func (s *Service) burstSummary(since time.Time) alerts.Burst {
	var b alerts.Burst
	ips, types, targets, passed, country := map[string]int{}, map[string]int{}, map[string]int{}, map[string]bool{}, map[string]string{}
	for _, ev := range s.ev.List(events.Filter{Since: since, Attacks: true}) {
		host := ev.RouteID
		if host == "" {
			host = ev.Host
		}
		switch ev.Action {
		case events.ActionBlocked:
		case events.ActionWouldBlock:
			passed[host] = true
		default:
			continue
		}
		b.Sampled++
		ips[ev.ClientIP]++
		if ev.Country != "" {
			country[ev.ClientIP] = ev.Country
		}
		types[ev.Category()]++
		t := host + " " + ev.Method + " " + ev.Path
		if w := ev.Where(); w != "" {
			t += ", " + w
		}
		targets[t]++
	}
	b.DistinctIPs = len(ips)
	b.IPs, b.Types, b.Targets = top3(ips), top3(types), top3(targets)
	for i, t := range b.IPs {
		// The first attacks of an IP have no country yet; a later one or the
		// lookup knows it.
		if cc := cmp.Or(country[t.Key], s.geo.cached(t.Key)); cc != "" {
			b.IPs[i].Key += " (" + cc + ")"
		}
	}
	for h := range passed {
		b.Passed = append(b.Passed, h)
	}
	sort.Strings(b.Passed)
	return b
}

func top3(m map[string]int) []alerts.Top {
	out := make([]alerts.Top, 0, len(m))
	for k, v := range m {
		out = append(out, alerts.Top{Key: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out[:min(len(out), 3)]
}

// Alerts exposes the notifier (test alert, delivery counters).
func (s *Service) Alerts() *alerts.Notifier { return s.notifier }

// AlertTick evaluates alert conditions now (tests and the UI test button).
func (s *Service) AlertTick() { s.notifier.Tick(context.Background(), s.alertProbe()) }

// Now is the service clock (Options.Now).
func (s *Service) Now() time.Time { return s.opts.Now() }

// DataDir is the directory holding config.json, history.jsonl and events.
func (s *Service) DataDir() string { return s.opts.DataDir }

// History holds the 30-day hourly decision counters behind the overview.
func (s *Service) History() *history.Store { return s.hist }

// Tally exposes the daily attack aggregates (rankings, reports).
func (s *Service) Tally() *tally.Store { return s.tally }

// GCPercent is the Go GC target currently active in the plugin process.
func (s *Service) GCPercent() int { return s.gc.active() }

// GCStartPercent is the GC target the process started with (GOGC, -1 = off).
func (s *Service) GCStartPercent() int { return s.gc.start() }
func (s *Service) LoadError() string   { s.mu.Lock(); defer s.mu.Unlock(); return s.loadError }
func (s *Service) Stats() Stats {
	s.mu.Lock()
	st := s.stats
	v := append([]float64(nil), s.latencies...)
	s.mu.Unlock()
	st.QoS = s.QoS()
	st.Capacity = s.capacitySnapshot()
	if len(v) > 0 {
		sort.Float64s(v)
		st.LatencyP95MS = v[(len(v)-1)*95/100]
	}
	return st
}
func (s *Service) Health() Health {
	p := s.acquire()
	if p == nil {
		return Health{Engine: engine.Health{Detail: "service stopped"}}
	}
	defer s.release(p)
	return Health{EngineName: p.cfg.Engine, Engine: p.engine.Health(), Revision: p.cfg.Revision, HistoryErrors: s.historyErrors.Load(), BodiesMissing: s.bodiesMissing.Load(), ZoraxyBodyKB: int(s.zoraxyBodyKB.Load())}
}
func (s *Service) Capabilities() engine.Capabilities {
	p := s.acquire()
	if p == nil {
		return engine.Capabilities{}
	}
	defer s.release(p)
	return p.engine.Capabilities()
}
func LoopbackHost(host string) bool {
	h := host
	if x, _, err := net.SplitHostPort(h); err == nil {
		h = x
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.IsLoopback()
}
func JSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
func (s *Service) IPCHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/inspect", s.inspect)
	mux.HandleFunc("/sniff/", s.sniff)
	mux.HandleFunc("/capture/", func(w http.ResponseWriter, r *http.Request) {
		// Required by the dynamic capture contract, but the WAF never accepts a
		// request, so nothing legitimate arrives here.
		http.Error(w, "WAF does not capture traffic", 404)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !LoopbackHost(r.Host) {
			http.Error(w, "Loopback Host required", 403)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
func (s *Service) inspect(w http.ResponseWriter, r *http.Request) {
	entry := s.opts.InspectionNow()
	if r.Method != "POST" {
		http.Error(w, "POST required", 405)
		return
	}
	p, ok := s.decodePayload(w, r)
	if !ok {
		return
	}
	snap := s.acquire()
	if snap == nil {
		http.Error(w, "Service stopped", 503)
		return
	}
	defer s.release(snap)
	path, _, _ := strings.Cut(p.RequestURI, "?")
	effective := snap.cfg.EffectiveRequest(p.Host, p.RouteID, p.Method, path, s.opts.Now())
	if p.HeadCut && p.Host == "" && snap.cfg.BlocksAnywhere() {
		effective.Mode = config.ModeBlock // it may be meant for a host that blocks
	}
	if effective.Mode == config.ModeOff {
		s.mu.Lock()
		s.stats.Skipped++
		s.mu.Unlock()
		JSON(w, wire.InspectResult{Action: "allow"})
		return
	}
	if status := p.HeadStatus(); status != 0 {
		JSON(w, s.refuseHead(snap, effective, p, status))
		return
	}
	result, err := s.evaluate(r.Context(), snap, effective, p, entry)
	if err == errSaturated {
		http.Error(w, "Inspection capacity exhausted", 503)
		return
	}
	if err != nil {
		http.Error(w, "WAF inspection failed", 503)
		return
	}
	JSON(w, result)
}

// sniff speaks Zoraxy's dynamic capture sniff protocol: 501 lets the request
// continue normally, 286 asks Zoraxy to answer the client with the status in
// X-Zoraxy-Deny-Status. The body prefix arrives with the same call. The WAF
// never answers 200 (accept), so it never has to proxy traffic itself.
func (s *Service) sniff(w http.ResponseWriter, r *http.Request) {
	entry := s.opts.InspectionNow()
	if r.Method != "POST" {
		http.Error(w, "POST required", 405)
		return
	}
	p, ok := s.decodePayload(w, r)
	if !ok {
		return
	}
	snap := s.acquire()
	if snap == nil {
		s.sniffFailure(w, false)
		return
	}
	defer s.release(snap)
	path, _, _ := strings.Cut(p.RequestURI, "?")
	effective := snap.cfg.EffectiveRequest(p.Host, p.RouteID, p.Method, path, s.opts.Now())
	if p.HeadCut && p.Host == "" && snap.cfg.BlocksAnywhere() {
		effective.Mode = config.ModeBlock // it may be meant for a host that blocks
	}
	if effective.Mode == config.ModeOff {
		s.mu.Lock()
		s.stats.Skipped++
		s.mu.Unlock()
		w.WriteHeader(wire.SniffSkip)
		return
	}
	if status := p.HeadStatus(); status != 0 {
		answerSniff(w, s.refuseHead(snap, effective, p, status))
		return
	}
	missing := s.noteBody(p, effective.MaxBodyKB)
	if missing {
		p.BodyTruncated = true
		// A missing body is not evidence that it exceeded the byte limit.
		// Keep partial coverage, but let the explicit failure policy below
		// decide missing-body rejection. On fail-open hosts, header/URI
		// detections still apply; fail-closed rejects missing input early.
		effective.RejectOversize = false
	}
	if missing && effective.FailClosed && effective.Mode == config.ModeBlock {
		// The request announced a body that Zoraxy did not send: inspection
		// would be incomplete, and fail-closed hosts reject what they cannot inspect.
		s.mu.Lock()
		s.stats.Oversize++
		s.mu.Unlock()
		s.hist.Record(events.ActionOversize)
		s.recordEarlyLimit(snap, effective, p, "body", events.ActionOversize, 503)
		w.Header().Set("X-Zoraxy-Deny-Status", "503")
		w.Header().Set("X-Zoraxy-Deny-Reason", "waf-body-missing")
		w.WriteHeader(wire.SniffDeny)
		return
	}
	result, err := s.evaluate(r.Context(), snap, effective, p, entry)
	if err != nil {
		// Fail closed only applies to enforcing hosts: report and learning
		// never block a request, not even when inspection fails.
		s.sniffFailure(w, effective.FailClosed && effective.Mode == config.ModeBlock)
		return
	}
	answerSniff(w, result)
}

func answerSniff(w http.ResponseWriter, result wire.InspectResult) {
	if result.Action == "deny" {
		w.Header().Set("X-Zoraxy-Deny-Status", strconv.Itoa(result.Status))
		if result.Reason != "" {
			w.Header().Set("X-Zoraxy-Deny-Reason", result.Reason)
		}
		w.WriteHeader(wire.SniffDeny)
		return
	}
	w.WriteHeader(wire.SniffSkip)
}

// sniffFailure maps an inspection failure to the configured failure policy:
// fail-closed answers the client 503, fail-open lets the request through.
func (s *Service) sniffFailure(w http.ResponseWriter, failClosed bool) {
	if failClosed {
		w.Header().Set("X-Zoraxy-Deny-Status", "503")
		w.Header().Set("X-Zoraxy-Deny-Reason", "waf-unavailable")
		w.WriteHeader(wire.SniffDeny)
		return
	}
	w.WriteHeader(wire.SniffSkip)
}

// denyReason is the short token Zoraxy writes into its access log
// (plugin-deny:waf-942100): the most severe rule that detected the attack
// (the first one on a tie), so a log line leads straight to the event in the
// WAF. The anomaly-score rules that only add up the detections are skipped.
func denyReason(d engine.Decision) string {
	for _, m := range d.Matches {
		if config.IsFieldLimitRule(m.RuleID) {
			// This rule rejected the request on its own; the score of the
			// other matches was never evaluated.
			return "waf-" + strconv.Itoa(m.RuleID)
		}
	}
	best, rank := 0, 99
	for _, m := range d.Matches {
		if m.RuleID >= 949000 && m.RuleID <= 949999 || m.RuleID >= 980000 && m.RuleID <= 980999 {
			continue
		}
		if r := severityRank(m.Severity); r < rank {
			best, rank = m.RuleID, r
		}
	}
	if best == 0 {
		return "waf"
	}
	return "waf-" + strconv.Itoa(best)
}

// severityRank orders CRS severities, most severe first.
func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "emergency":
		return 0
	case "alert":
		return 1
	case "critical":
		return 2
	case "error":
		return 3
	case "warning":
		return 4
	case "notice":
		return 5
	}
	return 6
}

// bodyPaused reports a body Zoraxy cut because the client paused while
// sending it, not because of its size. Zoraxy's size limit is a whole number
// of KiB (dynamic_capture_sniff_body_kb), so a size cut always ends on a KiB
// boundary; an empty or shorter cut can only come from its wait limit. A time
// cut that happens to end on a boundary counts as a size cut, as before.
func bodyPaused(p wire.InspectPayload) bool {
	return p.BodyIncluded && p.BodyTruncated && (len(p.Body) == 0 || len(p.Body)%1024 != 0)
}

// pausedWithin is a paused body that is not known to exceed limit bytes:
// neither the part that arrived nor the announced Content-Length is larger.
func pausedWithin(p wire.InspectPayload, limit int) bool {
	if !bodyPaused(p) || len(p.Body) > limit {
		return false
	}
	for k, v := range p.Header {
		if strings.EqualFold(k, "Content-Length") && len(v) > 0 {
			if n, err := strconv.Atoi(strings.TrimSpace(v[0])); err == nil && n > limit {
				return false
			}
		}
	}
	return true
}

// noteBody records whether Zoraxy delivers the body the host is set to
// inspect, so the overview can say when Zoraxy needs an update or a restart.
// It reports true when the request announced a body that did not arrive.
func (s *Service) noteBody(p wire.InspectPayload, wantKB int) (missing bool) {
	if !p.BodyIncluded {
		if declaresBody(p.Header) {
			s.bodiesMissing.Add(1)
			return true
		}
		return false
	}
	// Zoraxy sends bodies now (it was updated and restarted).
	s.bodiesMissing.Store(0)
	// Zoraxy cuts every body at one size for the whole plugin; a cut body is
	// that size. Note it when a host wants more, clear the note only when more
	// than the noted size arrives (a host with a small limit proves nothing).
	if noted := s.zoraxyBodyKB.Load(); noted > 0 && int64(len(p.Body)) > noted*1024 {
		s.zoraxyBodyKB.Store(0)
	}
	if p.BodyTruncated && !bodyPaused(p) && len(p.Body) < wantKB*1024 {
		s.zoraxyBodyKB.Store(int64(len(p.Body)+1023) / 1024) // rounded up: never 0 for a short cut
	}
	return false
}

// bodyKind names a cut body: a JSON, form or XML body is read field by
// field by the engine, so its uninspected rest is a gap; any other body
// (file uploads) is expected to be longer than the inspected prefix.
func bodyKind(h map[string][]string) string {
	for k, v := range h {
		if !strings.EqualFold(k, "Content-Type") || len(v) == 0 {
			continue
		}
		ct := strings.ToLower(v[0])
		if strings.Contains(ct, "json") || strings.Contains(ct, "x-www-form-urlencoded") || strings.Contains(ct, "xml") {
			return events.PartialBody
		}
	}
	return events.PartialUpload
}

// declaresBody reports whether the request headers announce a body.
func declaresBody(h map[string][]string) bool {
	for k, v := range h {
		switch strings.ToLower(k) {
		case "content-length":
			if len(v) > 0 {
				if n, err := strconv.Atoi(strings.TrimSpace(v[0])); err == nil && n > 0 {
					return true
				}
			}
		case "transfer-encoding":
			if len(v) > 0 && v[0] != "" {
				return true
			}
		}
	}
	return false
}

// maxPayload holds the longest request the WAF checks (wire.HeadStatus):
// address and host are sent twice and up to six times as long when encoded,
// then the headers and 128 KiB of body.
const maxPayload = 2 << 20

func (s *Service) decodePayload(w http.ResponseWriter, r *http.Request) (wire.InspectPayload, bool) {
	p, err := wire.DecodeInspectPayload(r.Body, maxPayload)
	if err != nil {
		s.mu.Lock()
		s.stats.BadRequests++
		s.mu.Unlock()
		http.Error(w, "Invalid inspection payload", 400)
		return wire.InspectPayload{}, false
	}
	p.HostHeader, p.Host = p.Host, config.RoutedHost(p.Host)
	p.ClientIPChecked = !p.HeadCut // without the headers nobody can tell
	peer := parseClientAddress(p.RemoteAddr)
	p.ClientIPVerified = p.ClientIPChecked && peer.IsValid() && (p.ClientIP == "" || parseClientAddress(p.ClientIP) == peer) && forwardHeadersAgree(p.Header, peer)
	if ip := effectiveClientIP(p); ip != p.ClientIP {
		p.ClientIPClaimed, p.ClientIP = p.ClientIP, ip
		s.mu.Lock()
		s.stats.ClientIPCorrected++
		s.mu.Unlock()
	}
	return p, true
}

var errSaturated = errors.New("inspection capacity exhausted")

// evaluate runs the engine for one request and records stats, history and
// events. It returns the decision, or an error when the engine failed or the
// service is saturated; the caller maps that to its transport.
func (s *Service) evaluate(ctx context.Context, snap *snapshot, effective config.Effective, p wire.InspectPayload, entered ...time.Time) (wire.InspectResult, error) {
	checked := false
	defer func() { s.capacityRecord(p.RequestURI, checked) }()
	measure := capacityBegin(ctx)
	defer measure("done")
	parent := ctx
	queued := s.opts.InspectionNow()
	if len(entered) > 0 {
		queued = entered[0]
	}
	clientLeft := func() (wire.InspectResult, error) {
		s.mu.Lock()
		s.stats.ClientLeft++
		s.mu.Unlock()
		return wire.InspectResult{}, parent.Err()
	}
	fields, text := snap.cfg.QoSClassification()
	lane := classifyQoS(p, fields, text)
	// Scoped parser overrides may reinterpret any body; conservatively reserve
	// heavy capacity without parsing the body twice before admission.
	pathForLane, _, _ := strings.Cut(p.RequestURI, "?")
	if len(p.Body) > 0 {
		for _, ex := range snap.cfg.Exceptions {
			if ex.Protocol != "" && snap.cfg.InForce(ex, s.Now()) && ex.MatchesScope(p.Host, p.RouteID, p.Method, pathForLane) {
				lane = admission.Heavy
				break
			}
		}
	}
	elapsed := s.opts.InspectionNow().Sub(queued)
	ctx, cancel := context.WithTimeout(ctx, time.Duration(effective.BodyTimeoutMS)*time.Millisecond-elapsed)
	defer cancel()
	meta := admission.NewMetadata(queued, p.Host, p.Method, p.RequestURI)
	lease, outcome := s.qos.Acquire(ctx, lane, admission.Identity{Effective: p.ClientIP, Claimed: p.ClientIPClaimed}, len(p.Body), meta)
	defer lease.Release()
	if outcome != admission.Started {
		corePassed := outcome == admission.CorePassed || s.opts.InspectionNow().Sub(queued) >= admission.CoreDeadline
		if parent.Err() != nil && !corePassed {
			return clientLeft()
		}
		if outcome == admission.Canceled && parent.Err() == nil {
			outcome = admission.Deadline
		}
		if corePassed {
			outcome = admission.CorePassed
		}
		s.qosMetrics.rejected(lane, outcome, float64(s.opts.InspectionNow().Sub(queued))/1e6)
		if !corePassed {
			if result, handled := s.knownOversizeAtCapacity(snap, effective, p, lane.String()); handled {
				return result, nil
			}
		}
		return s.qosRejected(snap, effective, p, lane, outcome, queued)
	}
	if parent.Err() != nil {
		return clientLeft()
	}
	start := s.opts.InspectionNow()
	measure("inspect")
	waitMS := float64(start.Sub(queued)) / float64(time.Millisecond)
	req := &engine.Request{ID: events.NewID(), Method: p.Method, RawURI: p.RequestURI, Proto: p.Proto, Host: p.Host, HostHeader: p.HostHeader, RouteID: p.RouteID, ClientIP: p.ClientIP, Header: p.Header, Body: p.Body, BodyTruncated: p.BodyTruncated}
	if len(req.Body) > effective.MaxBodyKB*1024 {
		req.Body = req.Body[:effective.MaxBodyKB*1024]
		req.BodyTruncated = true
	}
	path, _, _ := strings.Cut(req.RawURI, "?")
	input := countLimitInput(p)
	oversizePolicy := effective.StructuredOversize
	if input.ContentClass == "upload" {
		oversizePolicy = effective.UploadOversize
	}
	missingBody := !p.BodyIncluded && declaresBody(p.Header)
	opts, ids := s.inspectionOptions(snap, effective, req, path)
	d, err := snap.engine.Inspect(ctx, req, opts)
	measure("inspected")
	corePassed := s.opts.InspectionNow().Sub(queued) >= admission.CoreDeadline
	if err == nil && ctx.Err() == nil && parent.Err() == nil && !corePassed {
		s.qos.ObserveMetadata(meta, lane, s.opts.InspectionNow().Sub(start))
	}
	checked = err == nil && ctx.Err() == nil && parent.Err() == nil && !corePassed && !req.BodyTruncated && !missingBody && !input.Incomplete && !d.FieldLimit && d.InspectionLimit == ""
	s.qosMetrics.finished(lane, waitMS, float64(s.opts.InspectionNow().Sub(start))/1e6, s.opts.InspectionNow().Sub(queued) >= time.Duration(effective.BodyTimeoutMS)*time.Millisecond, corePassed, checked)
	if parent.Err() != nil && !corePassed {
		return clientLeft()
	}
	if corePassed {
		err = context.DeadlineExceeded
	}
	input.WaitMS = waitMS
	input.InspectMS = float64(s.opts.InspectionNow().Sub(start)) / float64(time.Millisecond)
	// Only completed field inspections provide a denominator. Parser failures,
	// early blocks and truncated bodies cannot prove how many values ran.
	if err == nil && ctx.Err() == nil && !d.Interrupted && !req.BodyTruncated && !input.Incomplete && input.BodyFieldCapped && (d.InspectionLimit == "" || d.InspectionLimit == "fields") {
		s.hist.RecordFieldCost(min(input.URLFields, effective.URLMaxFields)+min(input.BodyFields, effective.MaxFields), input.InspectMS)
	}
	if err == nil && !d.Interrupted {
		// A clean answer after the deadline counts as too slow (failure
		// policy). A detected attack is never discarded for being late:
		// on a fail-open host that would let it through.
		err = ctx.Err()
	}
	// JSON with a rest that cannot be checked is the request's doing, not a
	// failure of the WAF. The failure policy must not turn it into a pass: an
	// attack could hide behind it.
	uncheckable := errors.Is(err, engine.ErrResourceLimit)
	if uncheckable {
		// The parser's own rules only repeat the reason; an exception for them
		// would not let the request pass.
		d.Matches = slices.DeleteFunc(d.Matches, func(m engine.Match) bool { return m.RuleID == 200002 || config.IsFieldLimitRule(m.RuleID) })
	}
	inspectionFailed := err != nil && !uncheckable
	policyOversize := req.BodyTruncated && !missingBody && oversizePolicy == "reject"
	// The client stopped sending before Zoraxy's wait ran out: the rest of
	// the body is unread, not too large. Same rejection, own reason and 408.
	paused := pausedWithin(p, effective.MaxBodyKB*1024)
	byteStatus, byteReason, denyText := 413, "body", "waf-body-too-large"
	if paused {
		byteStatus, byteReason, denyText = 408, "body_wait", "waf-body-incomplete"
	}
	if policyOversize && !d.Interrupted && !corePassed {
		// A known byte-limit violation is an explicit policy decision, not
		// an engine failure that fail-open may silently turn into a pass.
		d.Interrupted, d.Status, err = true, byteStatus, nil
	}
	uncheckable = uncheckable && !policyOversize // the size limit comes first
	if uncheckable {
		d.Interrupted, d.Status, err = true, http.StatusBadRequest, nil
	}
	limitReason := d.InspectionLimit
	if policyOversize && d.Status == byteStatus {
		limitReason = byteReason
	}
	if limitReason == "" {
		switch {
		case ctx.Err() != nil, errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
			limitReason = "time"
		case d.FieldLimit:
			limitReason = "fields"
		case req.BodyTruncated:
			limitReason = byteReason
		}
	}
	duration := float64(s.opts.InspectionNow().Sub(start)) / float64(time.Millisecond)
	// What the engine did not see of a request it did inspect.
	partial := ""
	switch {
	case d.FieldLimit || d.InspectionLimit != "":
		partial = events.PartialFields
	case req.BodyTruncated:
		partial = bodyKind(req.Header) // also on an engine error: the event keeps saying the body was cut
	}
	if policyOversize && d.Status == byteStatus {
		partial = events.PartialBody
		if input.ContentClass == "upload" {
			partial = events.PartialUpload
		}
	}
	eventStatus := 0
	result := wire.InspectResult{Action: "allow"}
	action := events.ActionAllowed
	if err != nil {
		action = events.ActionError
		eventStatus = 503
	} else if d.Interrupted {
		action = events.ActionWouldBlock
		eventStatus = d.Status
		if eventStatus < 400 || eventStatus > 599 {
			eventStatus = 403
		}
		if effective.Mode == config.ModeBlock {
			action = events.ActionBlocked
			result.Action = "deny"
			result.Status = eventStatus
			result.Reason = denyReason(d)
			if policyOversize && d.Status == byteStatus {
				result.Reason = denyText
			}
			if uncheckable {
				result.Reason = "waf-" + strings.ReplaceAll(limitReason, "_", "-")
			}
		}
	} else if partial != "" {
		// What was inspected is clean, the rest was not seen: the body behind
		// the inspected prefix, or the fields behind the field limit (only
		// with an exception for the limit; without one the engine rejects).
		// Default is to let the request through with partial coverage (uploads
		// are normal traffic); reject_oversize turns a cut body into a 413 in
		// block mode.
		action = events.ActionOversize
		if req.BodyTruncated && effective.Mode == config.ModeBlock && effective.RejectOversize && (oversizePolicy == "legacy" || oversizePolicy == "") {
			result.Action = "deny"
			result.Status = byteStatus
			result.Reason = denyText
			// A prefix field policy did not cause this rejection: the byte
			// limit (or the client's pause) did. Name that cause in the event
			// and coalesced notice.
			limitReason, partial = byteReason, bodyKind(req.Header)
		}
		eventStatus = result.Status
	}
	s.mu.Lock()
	s.stats.Inspected++
	switch action {
	case events.ActionAllowed:
		s.stats.Allowed++
	case events.ActionWouldBlock:
		s.stats.WouldBlock++
	case events.ActionBlocked:
		s.stats.Blocked++
	case events.ActionError:
		s.stats.Errors++
	case events.ActionOversize:
		s.stats.Oversize++
	}
	if len(s.latencies) < 1024 {
		s.latencies = append(s.latencies, duration)
	} else {
		s.latencies[s.nextLatency] = duration
		s.nextLatency = (s.nextLatency + 1) % 1024
	}
	s.mu.Unlock()
	// Report mode counts too: the host list then also shows hosts Zoraxy's
	// route list does not (no API key), and a host entering learning starts
	// a fresh period anyway.
	if effective.Mode == config.ModeLearn || effective.Mode == config.ModeReport {
		s.learn.Observe(effective.Key, s.opts.Now())
		s.learn.ObservePath(effective.Key, path, learning.WithLoginHeader(req.Header), s.opts.Now())
	}
	if action == events.ActionAllowed { // all others are counted below, with their event
		s.hist.Record(action)
	}
	if err == nil && partial != "" && result.Action != "deny" {
		// Reached the service partly inspected: counted per host, also when
		// the inspected part held an attack the mode did not block. A request
		// the engine failed on was not inspected at all and counts as an error.
		s.hist.RecordPartial(effective.Key, partial)
	}
	unusual, learnedMax := s.observeLimitInput(effective, p, input, limitAction(effective, action, result.Action == "deny", err != nil))
	// The limits have their own notices. A request the rules refused is no
	// limit notice, even if its body was cut (events.RuleBlock).
	if limitReason != "" && !(events.Event{Action: action, Status: eventStatus, InspectionLimit: limitReason, Matches: d.Matches}).RuleBlock() {
		ref := input
		if action != events.ActionAllowed { // stored below under the request's ID
			ref.EventID, ref.Status = req.ID, eventStatus
			if corePassed { // Zoraxy forwarded it already: nothing was answered
				ref.Status = 0
			}
		}
		s.reportLimit(effective, p, ref, limitAction(effective, action, result.Action == "deny", err != nil), limitReason, unusual, learnedMax)
	}
	if action != events.ActionAllowed {
		// Allowed requests are counted, but never persisted. Avoid constructing
		// and scrubbing an event (and querying audit health) only to discard it.
		ev := events.FromRequest(req, d.Matches)
		ev.Lane = lane.String()
		ev.CorePassed = corePassed
		ev.ClientIPClaimed = p.ClientIPClaimed
		ev.ClientIPChecked = p.ClientIPChecked
		ev.ClientIPVerified = p.ClientIPVerified
		ev.Time = s.opts.Now().UTC()
		ev.Engine = snap.cfg.Engine
		ev.RuleSet = snap.ruleSet
		ev.Revision = snap.cfg.Revision
		ev.Mode = effective.Mode
		ev.Paranoia = effective.ParanoiaLevel
		ev.DurationMS = duration
		ev.BodyBytes = len(req.Body)
		stampLimits(&ev, effective, input, oversizePolicy)
		ev.BodyCut = req.BodyTruncated
		if p.BodyTruncated && s.zoraxyBodyKB.Load() > 0 {
			ev.BodyLimitBytes = min(ev.BodyLimitBytes, int(s.zoraxyBodyKB.Load())*1024)
		}
		ev.LimitAction = limitAction(effective, action, result.Action == "deny", err != nil)
		ev.Coverage = "full"
		if inspectionFailed || limitReason == "time" {
			ev.Coverage = "unknown"
		}
		if limitReason != "" {
			ev.FieldLimit, ev.FieldOverflow, ev.InspectionLimit = effective.MaxFields, effective.FieldOverflow, limitReason
			ev.LimitAction = limitAction(effective, action, result.Action == "deny", err != nil)
		}
		if partial != "" {
			ev.Partial = partial
			if ev.Coverage != "unknown" {
				ev.Coverage = "partial"
			}
		}
		ev.AnomalyScore = d.AnomalyScore
		ev.RuleDetails = d.RuleDetails
		ev.Exceptions = ids
		ev.Status = eventStatus
		ev.Action = action
		if inspectionFailed {
			ev.Error = ev.LimitExplanation()
		}
		if corePassed {
			ev.Error = "Core passed it on before inspection finished"
			if ev.InspectionLimit == "" || ev.InspectionLimit == "time" {
				ev.InspectionLimit = "core_passed"
			}
			ev.Coverage = "unknown"
		}
		meaning := ev.Meaning()
		attack := meaning == events.MeansAttack
		if meaning != "" {
			s.hist.RecordFlagged(action, meaning)
		} else {
			s.hist.Record(action)
		}
		// A limit block has its own alert; a wave of rule hits counts from
		// anywhere, a taken-over device in your own network included.
		if meaning != "" && meaning != events.MeansLimit {
			s.notifier.RecordAttack(action == events.ActionBlocked)
		}
		if meaning != "" {
			ev.Country = s.geo.cached(ev.ClientIP)
		}
		s.opts.Names.Name(ev.ClientIP) // looked up now, so alerts and lists can name it
		s.ev.Add(ev)
		if attack {
			s.tally.Add(attackOf(ev))
			// Counted first, then looked up: the answer adds the attacks
			// that waited for it to the country ranking.
			if ev.Country == "" {
				if cc := s.geo.of(ev.ClientIP, ev.Time); cc != "" {
					s.tally.AddCountry(ev.ClientIP, cc, ev.Time, 1) // known meanwhile
				}
			}
		}
		result.EventID = ev.ID
		if action == events.ActionWouldBlock && !uncheckable && (effective.Mode == config.ModeLearn || effective.Mode == config.ModeReport) {
			// Login is judged on all original header names; the event keeps a
			// capped list only.
			modernFieldFinding := effective.StructuredOversize != "legacy" && effective.StructuredOversize != "" && d.FieldLimit
			if policyOversize || modernFieldFinding {
				if modernFieldFinding {
					fieldEvent := ev
					fieldEvent.InspectionLimit = "fields"
					s.learn.RecordLimit(config.CanonicalHost(p.Host), fieldEvent)
				}
				if policyOversize && !paused {
					bodyEvent := ev
					bodyEvent.InspectionLimit = "body"
					s.learn.RecordLimit(config.CanonicalHost(p.Host), bodyEvent)
				}
				// Preserve independent attacks in the same request as ordinary
				// findings; accepting rejection must not dismiss those attacks.
				nonLimit := ev
				nonLimit.Matches = nil
				for _, m := range ev.Matches {
					if !modernFieldFinding || !config.IsFieldLimitRule(m.RuleID) {
						nonLimit.Matches = append(nonLimit.Matches, m)
					}
				}
				if len(nonLimit.Matches) > 0 {
					s.learn.Record(effective.Key, nonLimit, learning.WithLoginHeader(req.Header))
				}
			} else {
				s.learn.Record(effective.Key, ev, learning.WithLoginHeader(req.Header))
			}
		}
	}
	return result, err
}

// exceptionLabel names an exception for alerts.
func exceptionLabel(e config.Exception) string {
	if e.AllRules {
		return fmt.Sprintf("field %s not inspected on %s %s", e.Argument, e.Host, e.Path)
	}
	return fmt.Sprintf("rule %d on %s %s", e.RuleID, e.Host, e.Path)
}

// sortStored tells attacks from outside, own apps and mere limits apart in
// counters an older version wrote, once, from the event log. It also fills
// the rankings of a first start.
func (s *Service) sortStored() {
	fresh := s.tally.Fresh()
	if !fresh && !s.tally.Unsorted() && !s.hist.Unsorted() {
		return
	}
	var flagged []history.Flagged
	var stored []tally.Stored
	for _, ev := range s.ev.List(events.Filter{Action: events.ActionBlocked + "," + events.ActionWouldBlock}) {
		meaning := ev.Meaning()
		// At full capacity a recorded oversize request was counted as an error.
		if !(ev.NotInspected && ev.Action == events.ActionWouldBlock && ev.InspectionLimit == "body") {
			flagged = append(flagged, history.Flagged{Time: ev.Time, Meaning: meaning, Passed: ev.Action == events.ActionWouldBlock, Count: max(1, uint64(ev.CoalescedCount))})
		}
		switch {
		case fresh && meaning == events.MeansAttack:
			s.tally.Add(attackOf(ev))
		case !fresh && !ev.Uninspected(): // what older versions counted
			stored = append(stored, tally.Stored{Attack: attackOf(ev), Outside: meaning == events.MeansAttack})
		}
	}
	if s.hist.Unsorted() {
		s.hist.Sort(flagged)
	}
	if s.tally.Unsorted() {
		s.tally.Rebuild(stored)
	}
	s.tally.Flush()
}

// attackOf is the aggregate view of an attack event: the target is the
// Zoraxy rule when known (as in the rankings), the rule the first detection rule.
func attackOf(ev events.Event) tally.Attack {
	a := tally.Attack{Time: ev.Time, IP: ev.ClientIP, Country: ev.Country, Host: ev.RouteID, Category: ev.Category()}
	if a.Host == "" {
		a.Host = ev.Host
	}
	if m, ok := ev.FirstRule(); ok {
		a.RuleID, a.RuleText = strconv.Itoa(m.RuleID), m.Message
	}
	return a
}
