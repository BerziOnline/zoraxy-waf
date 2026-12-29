package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/limitstats"
	"zoraxy-waf-plugin/internal/service"
)

type eventGroup struct {
	eventRow
	Count     int    `json:"count"`
	possible  bool   // a rule stopped it and it looks like a mistake
	large     bool   // refused for its size, from your own network
	open      bool   // the current settings would still block at least one of these requests
	openID    string // the newest of those
	openLimit int
	key       string    // the pattern as stored with a decision to keep it blocked
	kept      bool      // decided on purpose, alone or with its security test
	run       *probeRun // the newest security test or scan these requests came with; others have groups of their own
	runs      []*probeRun
	openAt    time.Time // time of openID
	opens     int       // requests the current settings would still block, counted for tests only
	pattern   string    // the request pattern without its client (recurrence key)
	path      string    // path pattern, IDs replaced by *
	last      time.Time // newest event of the group
}
type decisionView struct {
	built    time.Time
	gen      uint64
	revision uint64 // settings and decisions the view was built with
	kept     uint64
	rows     []events.Event
	groups   []eventGroup
	byID     map[string]int // request to group
	activity decisionActivity
	probes   map[string]*probeRun // request to the security test or scan it belongs to
	decided  map[string]keptBlock // the decisions the view was built with
	config   *config.Config       // the settings the view was built with; nil: unknown
	seenOnce sync.Once            // builds seen on first use
	seen     []seenRequest
}

// Counts and timestamps share the same immutable snapshot as the Events list.
type decisionActivity struct {
	Since      *time.Time           `json:"since,omitempty"`
	Local      int                  `json:"local"`
	Possible   int                  `json:"possible"`
	Exceptions map[string]time.Time `json:"exceptions"`
	Addresses  map[string]time.Time `json:"addresses"`
	Large      []largeBlock         `json:"large"`  // newest first, at most maxLargeBlocks
	Probes     []probeRun           `json:"probes"` // security tests and scans with open requests, newest first
}

// largeBlock is an address of your own network's apps that refuses requests
// only for their size: all clients together.
type largeBlock struct {
	ID      string    `json:"id"` // the newest request
	Host    string    `json:"host"`
	Method  string    `json:"method"`
	Path    string    `json:"path"` // IDs replaced by *
	Kind    string    `json:"kind"` // upload or structured
	LimitKB int       `json:"limit_kb"`
	Count   int       `json:"count"`
	Clients int       `json:"clients"`
	Client  string    `json:"client"` // of the newest request
	Last    time.Time `json:"last"`
}

const maxLargeBlocks = 50

func recordMatch(m map[string]time.Time, id string, t time.Time) {
	if id != "" && t.After(m[id]) {
		m[id] = t
	}
}

type decisionCache struct {
	mu     sync.Mutex
	view   *decisionView
	config func() config.Config // nil: every recorded block counts as open
	kept   *keptBlocks
}

type addressChoice struct {
	Host, Method, Path, Kind string
	N                        int
}

func (a addressChoice) valid() bool {
	return limitstats.ValidHost(a.Host) && limitstats.ValidMethod(a.Method) && limitstats.ValidPattern(a.Path) && (a.Kind == "upload" || !strings.Contains(a.Path, limitstats.AnyName)) && (a.Kind == "upload" || a.Kind == "structured" || a.Kind == "fields" && a.N > 0 && a.N <= config.MaxFieldsLimit)
}

func scannerEvent(ev events.Event) bool {
	return events.ScannerRules(ev.Matches, func(m engine.Match) int { return m.RuleID })
}

// decisionRefresh bounds how long the shared decision view (grouped Events
// list, possible false alarms, last matches) may lag behind new events. It is
// below the UI's 3-second poll, so a just-blocked request shows on the next
// poll; concurrent tabs within the window share one build. A rebuild over the
// 10 000-event window costs noticeable time and short-lived memory, so it
// runs at most once per window and only when the event store changed.
const decisionRefresh = 2 * time.Second

func (c *decisionCache) read(store *events.Store) *decisionView {
	c.mu.Lock()
	defer c.mu.Unlock()
	var cfg config.Config
	if c.config != nil {
		cfg = c.config()
	}
	// A saved setting or decision shows at once: it is what closes a task. A
	// setting that ends reopens it within a minute.
	decisions, kept := c.kept.snapshot()
	if c.view != nil && c.view.revision == cfg.Revision && c.view.kept == kept && (time.Since(c.view.built) < decisionRefresh || time.Since(c.view.built) < time.Minute && c.view.gen == store.Generation()) {
		return c.view
	}
	rows, gen := store.NewestSnapshot(10000)
	now := time.Now()
	v := &decisionView{built: now, rows: rows, gen: gen, revision: cfg.Revision, kept: kept, decided: decisions, groups: []eventGroup{}, byID: make(map[string]int, len(rows))}
	if c.config != nil {
		v.config = &cfg
	}
	type key struct{ host, method, path, action, class, limit, source, shape string }
	// Compare recurrence across clients, without attributing another client's
	// requests to the source displayed on a group row.
	type sightings struct {
		first, last time.Time
		client      string
		multiple    bool
	}
	recurrence := map[key]sightings{}
	groupKeys := []key{}
	index := map[key]int{}
	v.activity = decisionActivity{Exceptions: map[string]time.Time{}, Addresses: map[string]time.Time{}, Large: []largeBlock{}, Probes: []probeRun{}}
	v.probes = probeRuns(rows)
	for i, ev := range rows {
		if !ev.Time.IsZero() && (v.activity.Since == nil || ev.Time.Before(*v.activity.Since)) {
			v.activity.Since = &rows[i].Time
		}
		for _, id := range ev.Exceptions {
			recordMatch(v.activity.Exceptions, id, ev.Time)
		}
		recordMatch(v.activity.Addresses, ev.PathBudgetID, ev.Time)
		parts := events.DetectionParts(ev)
		shape := []string{}

		for _, p := range parts {
			shape = append(shape, strconv.Itoa(p.RuleID)+":"+p.Argument)

		}
		sort.Strings(shape)
		encoded, _ := json.Marshal(shape)
		// Keep scanner and non-scanner counts separate so hiding one never hides the other.
		scanner := scannerEvent(ev)
		local := learning.VerifiedLocalEvent(ev)
		// Requests of a security test are decided with it: they never share a
		// group with others, nor open ones with decided ones.
		run, test, done := v.probes[ev.ID], "", false
		if run != nil {
			done = !ev.Time.After(decisions[run.source].At)
			test = ":test:" + strconv.FormatBool(done)
		}
		// The sheet gives one source and count; never attribute other clients to it.
		k := key{ev.Host, ev.Method, learning.Pattern(ev.Path), ev.Action, ev.ContentClass, ev.LimitKind(), strconv.FormatBool(ev.ClientIPVerified) + ":" + strconv.FormatBool(local) + ":" + ev.ClientIP + test, strconv.FormatBool(scanner) + string(encoded)}
		pattern := k
		pattern.source = ""
		eligible := ev.Action == events.ActionBlocked && len(parts) > 0 && !scanner && !ev.ByteBlock()
		// Refused for its size alone: no attack was found. The address may be
		// forged behind a proxy, so this only asks, it never suggests.
		large := ev.Action == events.ActionBlocked && ev.LimitKind() == "body" && ev.ByteBlock() && ev.LimitOnly() && learning.IsLocalEvent(ev)
		if eligible && ev.ClientIPVerified && ev.ClientIP != "" && !ev.Time.IsZero() {
			x := recurrence[pattern]
			if x.first.IsZero() || ev.Time.Before(x.first) {
				x.first = ev.Time
			}
			if ev.Time.After(x.last) {
				x.last = ev.Time
			}
			if x.client == "" {
				x.client = ev.ClientIP
			} else if x.client != ev.ClientIP {
				x.multiple = true
			}
			recurrence[pattern] = x
		}
		i, ok := index[k]
		if !ok {
			i = len(v.groups)
			index[k] = i
			groupKeys = append(groupKeys, pattern)
			rule, _ := ev.FirstRule()
			where := ev.Where()
			for _, part := range parts {
				if part.RuleID == rule.RuleID && part.Argument != "" {
					where = events.FieldDescription(part.Argument)
					break
				}
			}
			name := strings.Join([]string{pattern.host, pattern.method, pattern.path, pattern.action, pattern.class, pattern.limit, pattern.shape}, "\x00")
			sum := sha256.Sum256([]byte(name))
			v.groups = append(v.groups, eventGroup{key: hex.EncodeToString(sum[:8]), eventRow: eventRow{Event: ev, Trusted: true, Rule: rule.RuleID, Category: ev.Category(), Where: where, Mixed: ev.MixedAttack(), Strong: ev.StrongAttack(), Probe: run, LimitText: ev.LimitExplanation()}, run: run, kept: done,
				pattern: name, path: pattern.path})
		}
		g := &v.groups[i]
		v.byID[ev.ID] = i
		g.Count++
		if ev.Time.After(g.last) {
			g.last = ev.Time
		}
		g.Trusted = local
		g.Scanner = scanner
		g.Unconfirmed = learning.IsLocal(ev.ClientIP) && !ev.ClientIPVerified
		g.possible = g.possible || eligible && local
		g.large = g.large || large
		if (eligible || large) && (!g.open || run != nil && !done) && (c.config == nil || !passesNow(cfg, ev, now)) {
			if !g.open {
				g.open, g.openID, g.openLimit, g.openAt, g.run = true, ev.ID, ev.BodyLimitBytes, ev.Time, run // newest first
			}
			g.opens++
			if run != nil && !slices.Contains(g.runs, run) {
				g.runs = append(g.runs, run)
			}
		}
	}
	blocks := map[string]int{}
	clients := map[string]map[string]bool{}
	probeAt := map[string]int{}
	for i := range v.groups {
		g := &v.groups[i]
		x := recurrence[groupKeys[i]]
		g.possible = g.possible || g.ClientIPVerified && x.multiple && x.last.Sub(x.first) >= 24*time.Hour
		if _, ok := decisions[g.key]; ok {
			g.kept = true
		}
		// Decided: allowed by the current settings, or kept blocked on purpose.
		if g.possible || g.large {
			if !g.open || g.kept {
				g.possible, g.large = false, false
			}
		}
		// The security tests of a device are one task, not one per request.
		if g.run != nil && (g.possible || g.large) {
			at, ok := probeAt[g.run.source]
			if !ok {
				at = len(v.activity.Probes)
				probeAt[g.run.source] = at
				v.activity.Probes = append(v.activity.Probes, *g.run)
			}
			p := &v.activity.Probes[at]
			if x := *g.run; x.Last.After(p.Last) {
				x.Open, x.OpenID, x.openAt, x.open = p.Open, p.OpenID, p.openAt, p.open
				*p = x
			}
			p.Open += g.opens
			for _, r := range g.runs {
				if !slices.Contains(p.open, r) {
					p.open = append(p.open, r)
				}
			}
			p.Runs = len(p.open)
			if g.openAt.After(p.openAt) || p.OpenID == "" {
				p.OpenID, p.openAt = g.openID, g.openAt
			}
			continue
		}
		if g.large {
			at, ok := blocks[g.pattern]
			if !ok {
				if len(v.activity.Large) >= maxLargeBlocks {
					continue
				}
				at = len(v.activity.Large) // groups come newest first
				blocks[g.pattern] = at
				clients[g.pattern] = map[string]bool{}
				v.activity.Large = append(v.activity.Large, largeBlock{ID: g.openID, Host: g.Host, Method: g.Method, Path: g.path, Kind: g.ContentClass, LimitKB: g.openLimit / 1024, Client: g.ClientIP, Last: g.last})
			}
			clients[g.pattern][g.ClientIP] = true
			v.activity.Large[at].Count += g.Count
			v.activity.Large[at].Clients = len(clients[g.pattern])
		}
		if g.possible {
			if g.Trusted {
				v.activity.Local++
			}
			v.activity.Possible++
		}
	}
	slices.SortStableFunc(v.activity.Probes, func(a, b probeRun) int { return b.Last.Compare(a.Last) })
	c.view = v
	return v
}

// named adds the known names of own devices to the security tests and scans.
func named(s *service.Service, a decisionActivity) decisionActivity {
	a.Probes = slices.Clone(a.Probes)
	for i := range a.Probes {
		a.Probes[i].ClientName = s.Names().Name(a.Probes[i].Client)
	}
	return a
}

// keptLimits looks up limit notices among the decisions of this moment: true
// when the stored event of every request in the notice belongs to a pattern
// the admin keeps blocked. Anything it cannot find must be reported. nil
// without a decision. Built before the notifier takes its lock; the returned
// function only reads this snapshot.
func (c *decisionCache) keptLimits(store *events.Store) func(alerts.LimitRow) bool {
	if keys, _ := c.kept.snapshot(); len(keys) == 0 {
		return nil
	}
	v := c.read(store)
	return func(r alerts.LimitRow) bool {
		return r.Count > 0 && uint64(len(r.Events)) == r.Count && !slices.ContainsFunc(r.Events, func(id string) bool {
			i, ok := v.byID[id]
			return !ok || !v.groups[i].kept
		})
	}
}

// falseBlocks condenses the groups counted as "flagged requests" into one
// entry per request pattern, all clients together, for the alert.
func (c *decisionCache) falseBlocks(store *events.Store) []alerts.FalseBlock {
	v := c.read(store)
	out := []alerts.FalseBlock{}
	index := map[string]int{}
	sources := []map[string]int{}
	for _, g := range v.groups {
		if !g.possible {
			continue
		}
		if g.run != nil {
			if key := g.run.source; index[key] == 0 {
				index[key] = len(out) + 1
				at := slices.IndexFunc(v.activity.Probes, func(p probeRun) bool { return p.source == key })
				p := v.activity.Probes[at]
				out = append(out, alerts.FalseBlock{Key: key, Host: p.Host, Method: g.Method, Path: g.path, Rule: g.Rule, Category: g.Category, Count: p.Requests, Last: p.Last, Local: g.Trusted,
					Scan: &alerts.Scan{Event: p.OpenID, Kinds: p.Kinds, Seconds: p.Seconds}})
				sources = append(sources, map[string]int{p.Client: p.Requests})
			}
			continue
		}
		i, ok := index[g.pattern]
		if !ok {
			i = len(out)
			index[g.pattern] = i
			strong := ""
			if g.Strong != nil {
				strong = strconv.Itoa(g.Strong.Checks) + " " + g.Strong.Type + " checks"
			}
			out = append(out, alerts.FalseBlock{Strong: strong, Key: g.key, Host: g.Host, Method: g.Method, Path: g.path, Rule: g.Rule, Category: g.Category, Where: g.Where, Mixed: g.Mixed, Local: true})
			sources = append(sources, map[string]int{})
		}
		b := &out[i]
		b.Count += g.Count
		if g.ClientIP != "" {
			sources[i][g.ClientIP] += g.Count
		}
		if g.Trusted {
			b.LocalCount += g.Count
		} else {
			b.Local = false
		}
		if g.last.After(b.Last) {
			b.Last = g.last
		}
	}
	for i, m := range sources {
		top := make([]alerts.Top, 0, len(m))
		for ip, n := range m {
			top = append(top, alerts.Top{Key: ip, Count: n})
		}
		sort.Slice(top, func(a, b int) bool {
			if top[a].Count != top[b].Count {
				return top[a].Count > top[b].Count
			}
			return top[a].Key < top[b].Key
		})
		out[i].DistinctSources = len(top)
		out[i].Sources = top[:min(len(top), 3)]
	}
	return out
}

// groups lists the request groups as the Events list shows them (at most
// 200, newest first), with the list's filters: host, result, possible false
// blocks and scanners. The export uses the same rows.
func (cache *decisionCache) groups(s *service.Service, q url.Values) []eventGroup {
	view := cache.read(s.Events())
	out := []eventGroup{}
	for _, g := range view.groups {
		if q.Get("possible") == "1" && (!g.possible || g.run != nil) || q.Get("possible") == "size" && (!g.large || g.run != nil) || q.Get("host") != "" && q.Get("host") != g.Host || q.Get("hide_scanners") == "1" && g.Scanner {
			continue
		}
		// One result or several ("blocked,would_block"), as the event list reads them.
		if a := q.Get("action"); a != "" && a != "all" && !(events.Filter{Action: a}).Matches(g.Event) {
			continue
		}
		g.ClientName = s.Names().Name(g.ClientIP)
		out = append(out, g)
		if len(out) >= 200 {
			break
		}
	}
	listed := make([]events.Event, len(out))
	for i, g := range out {
		listed[i] = g.Event
	}
	budgets := s.FieldBudgetsForEvents(listed)
	for i, g := range out {
		if v, ok := budgets[service.BudgetEventKey(g.Event)]; ok && g.ContentClass == "structured" && g.LimitKind() == "fields" {
			out[i].FieldBudget = &v
			out[i].LimitText = g.LimitMeasurement()
		}
	}
	return out
}

func registerDecisions(mux *http.ServeMux, s *service.Service) *decisionCache {
	cache := &decisionCache{config: s.Current, kept: openKeptBlocks(s.DataDir())}
	s.SetFalseBlockSource(func() []alerts.FalseBlock { return cache.falseBlocks(s.Events()) })
	s.SetKeptLimitSource(func() func(alerts.LimitRow) bool { return cache.keptLimits(s.Events()) })
	mux.HandleFunc("/ui/api/decision-activity", func(w http.ResponseWriter, r *http.Request) {
		if method(w, r, "GET") {
			service.JSON(w, named(s, cache.read(s.Events()).activity))
		}
	})
	// Keep blocking: GET ?id= says whether the request is open under To do or
	// kept, POST {"id":…,"keep":true|false} decides for all requests like it.
	// "scan" stands for all security tests of its device: up to "until" they
	// are kept, later ones are asked about again.
	mux.HandleFunc("/ui/api/events/keep", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID    string    `json:"id"`
			Keep  *bool     `json:"keep"`
			Scan  bool      `json:"scan"`
			Until time.Time `json:"until"`
		}
		req.ID = r.URL.Query().Get("id")
		if r.Method != "GET" {
			if !method(w, r, "POST") {
				return
			}
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req) != nil || req.Keep == nil {
				http.Error(w, "Invalid request", 400)
				return
			}
		}
		v := cache.read(s.Events())
		i, ok := v.byID[req.ID]
		if !ok {
			http.Error(w, "This request is no longer stored.", 404)
			return
		}
		g := &v.groups[i]
		task := g.possible || g.large
		_, patternKept := v.decided[g.key]
		var test keptBlock // the decision about the security tests of the device
		if g.run != nil {
			test = v.decided[g.run.source]
		}
		if r.Method == "GET" {
			out := map[string]any{"task": task, "kept": g.kept}
			if g.run != nil && !patternKept && g.kept {
				out["scan"] = map[string]any{"until": test.At}
			} else if at := slices.IndexFunc(v.activity.Probes, func(p probeRun) bool { return g.run != nil && p.source == g.run.source }); task && at >= 0 {
				p := v.activity.Probes[at]
				out["scan"] = map[string]any{"until": p.Last, "open": p.Open, "runs": p.Runs}
			}
			service.JSON(w, out)
			return
		}
		keep, x := *req.Keep, keptBlock{Key: g.key, Host: g.Host, Method: g.Method, Path: g.path, At: s.Now().UTC()}
		valid := !keep || task || g.kept
		if req.Scan {
			// "until" is what the admin saw: a request of these tests, or the
			// decision to take back. Undo goes back one decision.
			valid = g.run != nil
			if valid && keep {
				valid = req.Until.After(test.At) && slices.ContainsFunc(v.rows, func(ev events.Event) bool {
					run := v.probes[ev.ID]
					return run != nil && run.source == g.run.source && ev.Time.Equal(req.Until)
				})
			} else if valid {
				valid = !test.At.IsZero() && test.At.Equal(req.Until)
			}
			if valid {
				x = keptBlock{Key: g.run.source, Host: g.Host, At: req.Until.UTC()}
				if keep && !test.At.IsZero() {
					x.Before = &test.At
				} else if !keep && test.Before != nil {
					x.At, keep = *test.Before, true
				}
			}
		} else if g.run != nil {
			valid = !keep && patternKept // decided with its test
		}
		if !valid {
			http.Error(w, "This request is already decided or has changed. Reload the page.", http.StatusConflict)
			return
		}
		err := cache.kept.set(x, keep, v.kept)
		if errors.Is(err, errKeptChanged) {
			http.Error(w, "Another decision was saved at the same moment. Reload the page.", http.StatusConflict)
			return
		}
		if err != nil {
			log.Printf("keep blocking: %v", err)
			http.Error(w, "The decision could not be saved. Check disk space and permissions.", 500)
			return
		}
		service.JSON(w, named(s, cache.read(s.Events()).activity))
	})
	mux.HandleFunc("/ui/api/event-groups", func(w http.ResponseWriter, r *http.Request) {
		if method(w, r, "GET") {
			service.JSON(w, cache.groups(s, r.URL.Query()))
		}
	})
	registerSeen(mux, s, cache)
	mux.HandleFunc("/ui/api/exceptions/preview", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		var req struct {
			Parts   []config.Exception `json:"parts"`
			Address *addressChoice     `json:"address"`
		}
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		d.DisallowUnknownFields()
		if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF || len(req.Parts) > 64 || req.Address != nil && !req.Address.valid() {
			http.Error(w, "Invalid exception preview.", 400)
			return
		}
		now := s.Now()
		test := config.Default()
		for i := range req.Parts {
			x := &req.Parts[i]
			x.ID = strconv.Itoa(i)
			x.CreatedAt = now
			x.NoExpiry = false
			x.ExpiresAt = now.Add(config.DefaultExceptionLife)
			x.Reason = "Request preview"
			if x.MediaType != "" || x.AllRules || x.Source != "" || x.Method == "" || x.PathSyntax != 2 || strings.HasSuffix(x.Path, "*") || !events.IsDetectionRule(x.RuleID) {
				http.Error(w, "Unsupported exception scope.", 400)
				return
			}
		}
		test.Exceptions = req.Parts
		if err := test.Validate(); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		view := cache.read(s.Events())
		service.JSON(w, previewDecisions(view.rows, req.Parts, s.Current(), now, req.Address))
	})
	return cache
}

// Compare recorded detections, not redacted values. A request only counts as
// passing when every recorded detection target is covered by the draft.
func previewDecisions(rows []events.Event, parts []config.Exception, c config.Config, now time.Time, address *addressChoice) map[string]any {
	host := ""
	if address != nil {
		host = address.Host
	} else if len(parts) != 0 {
		host = parts[0].Host
	}
	hostHasBlock := false
	pass, stay, untrusted, existing := 0, 0, false, false
	var since, until *time.Time
	for _, ev := range rows {
		if !ev.Time.IsZero() {
			stamp := ev.Time
			if since == nil || stamp.Before(*since) {
				since = &stamp
			}
			if until == nil || stamp.After(*until) {
				until = &stamp
			}
		}
		if ev.Action != events.ActionBlocked && !(ev.Action == events.ActionOversize && (ev.Status == 413 || ev.LimitAction == "blocked")) {
			continue
		}
		hostHasBlock = hostHasBlock || (host != "" && ev.Host == host)
		kind := ev.LimitKind()
		// A client pause or JSON too complex to check stays blocked: no
		// exception covers it.
		all, anyHit := kind == "body" || !ev.ByteBlock(), false
		limitStop := (kind == "body" || kind == "fields") && (ev.Status == 413 || ev.LimitAction == "blocked" || ev.Action == events.ActionBlocked) && !ev.RuleBlock()
		if limitStop {
			same := address != nil && ev.Host == address.Host && ev.Method == address.Method && limitstats.Match(address.Path, ev.Path)
			class := same && (kind == "fields" && address.Kind == "fields" || kind == "body" && ev.ContentClass == address.Kind)
			anyHit = class
			all = class && (kind != "fields" || !ev.CountsIncomplete && max(ev.BodyFields, ev.URLFields) > 0 && max(ev.BodyFields, ev.URLFields) <= address.N)
		}
		for _, m := range ev.Matches {
			if limitStop && kind == "fields" && (m.RuleID == config.FieldLimitRuleURL || m.RuleID == config.FieldLimitRuleBody) {
				continue
			}
			if !events.IsDetectionRule(m.RuleID) {
				continue
			}
			targets := m.Targets
			if len(targets) == 0 {
				targets = []string{""}
			}
			for _, target := range targets {
				hits := func(x config.Exception) bool { return x.RuleID == m.RuleID && liftsTarget(x, ev, target) }
				covered := false
				for _, x := range parts {
					if hits(x) {
						covered = true
						break
					}
				}
				if covered {
					anyHit = true
					if !existing {
						for _, x := range c.Exceptions {
							if x.Protocol == "" && c.InForce(x, now) && hits(x) {
								existing = true
								break
							}
						}
					}
				}
				all = all && covered
			}
		}
		if anyHit {
			if all {
				pass++
			} else {
				stay++
			}
			untrusted = untrusted || !learning.VerifiedLocalEvent(ev)
		}
	}
	return map[string]any{"host_has_block": hostHasBlock, "would_pass": pass, "still_blocked": stay, "untrusted": untrusted, "existing_coverage": existing, "since": since, "until": until, "revision": c.Revision}
}
