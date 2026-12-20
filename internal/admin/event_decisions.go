package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/fieldscope"
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/limitstats"
	"zoraxy-waf-plugin/internal/service"
)

type eventGroup struct {
	eventRow
	Count    int `json:"count"`
	possible bool
	pattern  string    // the request pattern without its client (recurrence key)
	path     string    // path pattern, IDs replaced by *
	last     time.Time // newest event of the group
}
type decisionView struct {
	built    time.Time
	gen      uint64
	rows     []events.Event
	groups   []eventGroup
	activity decisionActivity
}

// Counts and timestamps share the same immutable snapshot as the Events list.
type decisionActivity struct {
	Since      *time.Time           `json:"since,omitempty"`
	Local      int                  `json:"local"`
	Possible   int                  `json:"possible"`
	Exceptions map[string]time.Time `json:"exceptions"`
	Addresses  map[string]time.Time `json:"addresses"`
}

func recordMatch(m map[string]time.Time, id string, t time.Time) {
	if id != "" && t.After(m[id]) {
		m[id] = t
	}
}

type decisionCache struct {
	mu   sync.Mutex
	view *decisionView
}

type addressChoice struct {
	Host, Method, Path, Kind string
	N                        int
}

func (a addressChoice) valid() bool {
	return limitstats.ValidHost(a.Host) && limitstats.ValidMethod(a.Method) && limitstats.ValidPath(a.Path) && (a.Kind == "upload" || a.Kind == "structured" || a.Kind == "fields" && a.N > 0 && a.N <= config.MaxFieldsLimit)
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
	if c.view != nil && (time.Since(c.view.built) < decisionRefresh || c.view.gen == store.Generation()) {
		return c.view
	}
	rows, gen := store.NewestSnapshot(10000)
	v := &decisionView{built: time.Now(), rows: rows, gen: gen, groups: []eventGroup{}}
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
	v.activity = decisionActivity{Exceptions: map[string]time.Time{}, Addresses: map[string]time.Time{}}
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
		// The sheet gives one source and count; never attribute other clients to it.
		k := key{ev.Host, ev.Method, learning.Pattern(ev.Path), ev.Action, ev.ContentClass, ev.LimitKind(), strconv.FormatBool(ev.ClientIPVerified) + ":" + strconv.FormatBool(local) + ":" + ev.ClientIP, strconv.FormatBool(scanner) + string(encoded)}
		pattern := k
		pattern.source = ""
		eligible := ev.Action == events.ActionBlocked && len(parts) > 0 && !scanner && !byteBlock(ev)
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
			v.groups = append(v.groups, eventGroup{eventRow: eventRow{Event: ev, Trusted: true, Rule: rule.RuleID, Category: ev.Category(), Where: where, LimitText: ev.LimitExplanation()},
				pattern: strings.Join([]string{pattern.host, pattern.method, pattern.path, pattern.action, pattern.class, pattern.limit, pattern.shape}, "\x00"), path: pattern.path})
		}
		g := &v.groups[i]
		g.Count++
		if ev.Time.After(g.last) {
			g.last = ev.Time
		}
		g.Trusted = local
		g.Scanner = scanner
		g.Unconfirmed = learning.IsLocal(ev.ClientIP) && !ev.ClientIPVerified
		g.possible = eligible && local
	}
	for i := range v.groups {
		g := &v.groups[i]
		x := recurrence[groupKeys[i]]
		g.possible = g.possible || g.ClientIPVerified && x.multiple && x.last.Sub(x.first) >= 24*time.Hour
		if g.possible {
			if g.Trusted {
				v.activity.Local++
			}
			v.activity.Possible++
		}
	}
	c.view = v
	return v
}

// byteBlock is a block by the byte policy: the body was over the limit (413)
// or the client paused while sending it (408). Such a request stays blocked
// whatever rules it also touched, so allowing a rule would change nothing.
func byteBlock(ev events.Event) bool {
	k := ev.LimitKind()
	return k == "body" && ev.Status == 413 || k == "body_wait" && ev.Status == 408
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
		i, ok := index[g.pattern]
		if !ok {
			sum := sha256.Sum256([]byte(g.pattern))
			i = len(out)
			index[g.pattern] = i
			out = append(out, alerts.FalseBlock{Key: hex.EncodeToString(sum[:8]), Host: g.Host, Method: g.Method, Path: g.path, Rule: g.Rule, Category: g.Category, Where: g.Where, Local: true})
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
		if q.Get("possible") == "1" && !g.possible || q.Get("host") != "" && q.Get("host") != g.Host || q.Get("hide_scanners") == "1" && g.Scanner {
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
	cache := new(decisionCache)
	s.SetFalseBlockSource(func() []alerts.FalseBlock { return cache.falseBlocks(s.Events()) })
	mux.HandleFunc("/ui/api/decision-activity", func(w http.ResponseWriter, r *http.Request) {
		if method(w, r, "GET") {
			service.JSON(w, cache.read(s.Events()).activity)
		}
	})
	mux.HandleFunc("/ui/api/event-groups", func(w http.ResponseWriter, r *http.Request) {
		if method(w, r, "GET") {
			service.JSON(w, cache.groups(s, r.URL.Query()))
		}
	})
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
			if x.Protocol != "" || x.MediaType != "" || x.AllRules || x.Source != "" || x.Method == "" || x.PathSyntax != 2 || strings.HasSuffix(x.Path, "*") || !events.IsDetectionRule(x.RuleID) {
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
		// A client pause stays blocked: no exception or address setting covers it.
		all, anyHit := !(kind == "body_wait" && ev.Status == 408), false
		limitStop := (kind == "body" || kind == "fields") && (ev.Status == 413 || ev.LimitAction == "blocked" || ev.Action == events.ActionBlocked)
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
				v, arg, _ := strings.Cut(target, ":")
				hits := func(x config.Exception) bool {
					if x.RuleID != m.RuleID || !x.MatchesScope(ev.Host, ev.RouteID, ev.Method, ev.Path) {
						return false
					}
					if x.Argument == "" {
						return true
					}
					switch v {
					case "ARGS", "ARGS_NAMES", "ARGS_GET", "ARGS_GET_NAMES", "ARGS_POST", "ARGS_POST_NAMES":
						return fieldscope.Matches(x.Argument, arg)
					}
					return false
				}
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
