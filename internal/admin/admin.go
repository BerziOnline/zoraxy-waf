// Package admin serves the embedded Zoraxy plugin UI and its private API.
package admin

import (
	"bytes"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"io/fs"
	"log"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"
	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/engine/coraza"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/pathscope"
	"zoraxy-waf-plugin/internal/service"
)

//go:embed web/*
var web embed.FS
var errConflict = errors.New("configuration changed; reload before saving")

func publicConfig(c config.Config) config.Config {
	c.CrowdSec.APIKey = ""
	c.Alerts = c.Alerts.Public()
	return c
}

// keepSinkTokens restores the stored token of a receiver the UI shows as
// "stored", but only for the same address: a token never follows a changed URL.
func keepSinkTokens(c *config.Config, old config.Config) {
	stored := map[string]alerts.Sink{}
	for _, k := range old.Alerts.Sinks {
		stored[k.ID] = k
	}
	for i, k := range c.Alerts.Sinks {
		if k.Token != "stored" {
			continue
		}
		c.Alerts.Sinks[i].Token = ""
		if was, ok := stored[k.ID]; ok && was.URL == k.URL {
			c.Alerts.Sinks[i].Token = was.Token
		}
	}
}

// keepMailPassword restores the stored mail password the UI shows as
// "stored", but only for the same server and user: a password never follows
// a changed address.
func keepMailPassword(c *config.Config, old config.Config) {
	if c.Alerts.SMTP.Password != "stored" {
		return
	}
	c.Alerts.SMTP.Password = ""
	// The password belongs to the account on that server: another port or
	// encryption keeps it, another server or user name never gets it.
	if was := old.Alerts.SMTP; was.Host == c.Alerts.SMTP.Host && was.Username == c.Alerts.SMTP.Username {
		c.Alerts.SMTP.Password = was.Password
	}
}

// eventRow is an event as listed in the UI: the stored record plus the
// derived attack category, so the table and the overview name attacks alike.
type eventRow struct {
	Unconfirmed bool                     `json:"unconfirmed,omitempty"`
	Scanner     bool                     `json:"scanner,omitempty"`
	Trusted     bool                     `json:"trusted"`
	FieldBudget *service.FieldBudgetView `json:"field_budget,omitempty"`
	LimitText   string                   `json:"limit_text,omitempty"`
	events.Event
	Category string         `json:"category"`
	Where    string         `json:"where,omitempty"`  // part of the request the attack was in
	Rule     int            `json:"rule,omitempty"`   // first detection rule
	Mixed    []string       `json:"mixed,omitempty"`  // attack types that hit one field together
	Strong   *events.Strong `json:"strong,omitempty"` // attack type several rules agree on in one field
	Probe    *probeRun      `json:"probe,omitempty"`  // the security test or scan it belongs to
	// ClientName: host name of an own-network client (reverse DNS), when known.
	ClientName string `json:"client_name,omitempty"`
}

func Handler(s *service.Service) http.Handler {
	mux := http.NewServeMux()
	registerProfiles(mux, s)
	registerCommunity(mux, s)
	registerReports(mux, s)
	registerLimits(mux, s)
	decisions := registerDecisions(mux, s)
	mux.HandleFunc("/ui/api/rule-facts", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		facts, err := coraza.RuleFacts()
		if err != nil {
			http.Error(w, "Rule details unavailable", 500)
			return
		}
		service.JSON(w, facts)
	})
	mux.HandleFunc("/ui/api/state", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		c := s.Current()
		strict := config.Default()
		service.JSON(w, map[string]any{"strict_limits": map[string]string{"upload_oversize": strict.UploadOversize, "structured_oversize": strict.StructuredOversize, "url_field_overflow": strict.URLFieldOverflow, "field_overflow": strict.FieldOverflow}, "field_cost": s.History().FieldCost(), "config": publicConfig(c), "api_key_set": c.CrowdSec.APIKey != "", "capabilities": s.Capabilities(), "health": s.Health(), "stats": s.Stats(), "event_stats": s.Events().Stats(), "load_error": s.LoadError(), "event_settings_restart_required": true, "gc_percent": s.GCPercent(), "gc_start_percent": s.GCStartPercent(), "cpu_cores": runtime.GOMAXPROCS(0), "alert_stats": s.Alerts().Stats(), "setup_required": c.SetupRequired(), "learning_error": s.Learning().LoadError()})
	})
	mux.HandleFunc("/ui/api/summary", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		service.JSON(w, summarize(s, time.Now(), time.Local, r.URL.Query().Get("period")))
	})
	mux.HandleFunc("/ui/api/widget", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		service.JSON(w, widget(summarize(s, time.Now(), time.Local, "7d")))
	})
	mux.HandleFunc("/ui/api/config", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "PUT") {
			return
		}
		var c config.Config
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			http.Error(w, "Invalid configuration JSON", 400)
			return
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			http.Error(w, "Invalid configuration JSON", 400)
			return
		}
		if err := dec.Decode(new(any)); err != io.EOF {
			http.Error(w, "Trailing configuration data", 400)
			return
		}
		// A page loaded before a switch existed does not send it (a bool
		// cannot tell "absent" from "off" after decoding).
		var sent struct {
			Alerts *struct {
				FalseBlocks *bool `json:"false_blocks"`
			} `json:"alerts"`
		}
		_ = json.Unmarshal(body, &sent)
		keepFalseBlocks := sent.Alerts == nil || sent.Alerts.FalseBlocks == nil
		saved, err := s.Apply(func(old *config.Config) error {
			if c.Revision != old.Revision {
				return errConflict
			}
			// Activation is server-owned: a fresh install is switched on only
			// through /api/activate, never by a plain save.
			c.Learning.ActivatedAt = old.Learning.ActivatedAt
			if old.SetupRequired() && !c.SetupRequired() {
				return service.ErrActivationRequired
			}
			// An install that was switched on before activation existed (an
			// older version, or settings written by hand) counts as activated,
			// so switching it off and on again never brings the setup back.
			if c.Learning.ActivatedAt.IsZero() && !old.SetupRequired() {
				c.Learning.ActivatedAt = s.Now().UTC()
			}
			if c.CrowdSec.APIKey == "" {
				c.CrowdSec.APIKey = old.CrowdSec.APIKey
			}
			keepSinkTokens(&c, *old)
			keepMailPassword(&c, *old)
			// A page loaded before the setting existed does not send it.
			if c.ExpiredExceptions == "" {
				c.ExpiredExceptions = old.ExpiredExceptions
			}
			if keepFalseBlocks {
				c.Alerts.FalseBlocks = old.Alerts.FalseBlocks
			}
			// The revision is owned by the service, never by the client.
			*old = c.Clone()
			return nil
		})
		if err != nil {
			code := 400
			if errors.Is(err, errConflict) || errors.Is(err, service.ErrActivationRequired) {
				code = 409
			}
			if errors.Is(err, engine.ErrUnsupported) {
				code = 422
			}
			http.Error(w, "Configuration rejected: "+safeConfigError(err), code)
			return
		}
		w.Header().Set("X-WAF-Undo-Available", strconv.FormatBool(s.CanUndo(saved.Revision)))
		service.JSON(w, publicConfig(saved))
	})
	mux.HandleFunc("/ui/api/activate", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		var req struct {
			Mode       string `json:"mode"`
			Days       int    `json:"days"`
			AcceptRisk bool   `json:"accept_risk"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil {
			http.Error(w, "Invalid activation request", 400)
			return
		}
		saved, err := s.Activate(req.Mode, req.Days, req.AcceptRisk)
		if err != nil {
			code := 400
			msg := safeConfigError(err)
			if errors.Is(err, service.ErrAlreadyActive) {
				code, msg = 409, err.Error()
			}
			http.Error(w, "Activation rejected: "+msg, code)
			return
		}
		service.JSON(w, publicConfig(saved))
	})
	mux.HandleFunc("/ui/api/hosts", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		rows, info := s.HostStatuses(20 * time.Second)
		budgetHosts := make([]string, 0, len(rows))
		for _, row := range rows {
			budgetHosts = append(budgetHosts, row.Host)
		}
		service.JSON(w, map[string]any{"maintenance_seconds": s.MaintenanceInterval().Seconds(), "field_budgets": s.FieldBudgetViewsForHosts(budgetHosts), "hosts": rows, "routes": info, "learning": service.SummarizeLearning(rows), "suggest_after": service.SuggestMethodAfter, "crs_methods": config.CRSMethods, "app_methods": config.AppMethods})
	})
	mux.HandleFunc("/ui/api/hosts/restart", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		var req struct {
			Host string `json:"host"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil || req.Host == "" {
			http.Error(w, "Invalid request", 400)
			return
		}
		saved, err := s.RestartLearning(req.Host)
		if err != nil {
			code := 400
			if errors.Is(err, service.ErrActivationRequired) {
				code = 409
			}
			http.Error(w, "Restart rejected: "+safeConfigError(err), code)
			return
		}
		service.JSON(w, publicConfig(saved))
	})
	mux.HandleFunc("/ui/api/findings/dismiss", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		var req struct {
			Host      string `json:"host"`
			Key       string `json:"key"`
			Dismissed bool   `json:"dismissed"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<10)).Decode(&req); err != nil || req.Host == "" || req.Key == "" {
			http.Error(w, "Invalid request", 400)
			return
		}
		if err := s.DismissFinding(req.Host, req.Key, req.Dismissed); err != nil {
			var graduated *service.AlreadyBlocking
			if errors.As(err, &graduated) {
				http.Error(w, graduated.Error(), http.StatusConflict)
				return
			}
			http.Error(w, "Decision not found", 404)
			return
		}
		service.JSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("/ui/api/alerts/test", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		if err := s.Alerts().Test(r.Context()); err != nil {
			http.Error(w, "Test alert failed: "+err.Error(), 502)
			return
		}
		service.JSON(w, s.Alerts().Stats())
	})
	mux.HandleFunc("/ui/api/changes", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		list, err := s.Changes(50)
		if err != nil {
			http.Error(w, "Change history unreadable", 500)
			return
		}
		if list == nil {
			list = []config.PublicHistoryEntry{}
		}
		service.JSON(w, list)
	})
	mux.HandleFunc("/ui/api/changes/revert", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		var req struct {
			Revision     uint64  `json:"revision"`
			UndoRevision *uint64 `json:"undo_revision,omitempty"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil || req.Revision == 0 && req.UndoRevision == nil || req.UndoRevision != nil && (*req.UndoRevision == 0 || req.Revision != *req.UndoRevision-1) {
			http.Error(w, "Invalid revert request", 400)
			return
		}
		saved, err := s.RevertChecked(req.Revision, req.UndoRevision)
		if errors.Is(err, service.ErrUndoChanged) {
			http.Error(w, err.Error(), 409)
			return
		}
		if err != nil {
			code := 400
			if errors.Is(err, engine.ErrUnsupported) {
				code = 422
			}
			http.Error(w, "Rollback rejected: "+safeConfigError(err), code)
			return
		}
		service.JSON(w, publicConfig(saved))
	})
	mux.HandleFunc("/ui/api/selftest", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		var input struct {
			Host string `json:"host"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&input) != nil {
			http.Error(w, "Invalid request body", 400)
			return
		}
		result, err := s.SelfTest(r.Context(), input.Host)
		if err != nil {
			status := 400
			if errors.Is(err, service.ErrSelfTestStopped) {
				status = 503
			}
			http.Error(w, err.Error(), status)
			return
		}
		service.JSON(w, result)
	})
	mux.HandleFunc("/ui/api/events", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		f, err := filter(r)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		var list []events.Event
		if r.URL.Query().Get("hide_scanners") == "1" {
			for _, ev := range decisions.read(s.Events()).rows {
				if f.Matches(ev) && !scannerEvent(ev) {
					list = append(list, ev)
					if f.Limit > 0 && len(list) >= f.Limit {
						break
					}
				}
			}
		} else {
			list = s.Events().List(f)
		}
		out := make([]eventRow, 0, len(list))
		budgets := s.FieldBudgetsForEvents(list)
		probes := decisions.read(s.Events()).probes
		for _, ev := range list {
			m, _ := ev.FirstRule()
			row := eventRow{Unconfirmed: learning.IsLocal(ev.ClientIP) && !ev.ClientIPVerified, Scanner: scannerEvent(ev), Trusted: learning.VerifiedLocalEvent(ev), LimitText: ev.LimitExplanation(), Event: ev, Category: ev.Category(), Where: ev.Where(), Rule: m.RuleID, Mixed: ev.MixedAttack(), Strong: ev.StrongAttack(), Probe: probes[ev.ID], ClientName: s.Names().Name(ev.ClientIP)}
			if v, ok := budgets[service.BudgetEventKey(ev)]; ok && ev.ContentClass == "structured" && ev.LimitKind() == "fields" {
				row.FieldBudget = &v
				row.LimitText = ev.LimitMeasurement()
			}
			out = append(out, row)
		}
		service.JSON(w, out)
	})
	// The plugin page address alerts link to: GET reads it; POST
	// {"base":…,"learn":true} records the address the page was opened with
	// (ignored while one is pinned), {"base":…} pins one, {"base":""} unpins.
	mux.HandleFunc("/ui/api/alert-link", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			service.JSON(w, s.AlertLink())
			return
		}
		if !method(w, r, "POST") {
			return
		}
		var in struct {
			Base  string `json:"base"`
			Learn bool   `json:"learn"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
			http.Error(w, "Invalid request", 400)
			return
		}
		set := s.SetAlertLink
		if in.Learn {
			set = s.LearnAlertLink
		}
		l, err := set(in.Base)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		service.JSON(w, l)
	})
	mux.HandleFunc("/ui/api/events-retention", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		var oldest *time.Time
		for _, ev := range s.Events().List(events.Filter{}) {
			if !ev.Time.IsZero() && (oldest == nil || ev.Time.Before(*oldest)) {
				stamp := ev.Time
				oldest = &stamp
			}
		}
		service.JSON(w, struct {
			Oldest *time.Time `json:"oldest_kept"`
		}{oldest})
	})
	mux.HandleFunc("/ui/api/export", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		f, err := filter(r)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		// Grouped list: the export holds the groups it shows (count, newest
		// request of each), not the newest single events.
		if r.URL.Query().Get("grouped") == "1" {
			w.Header().Set("Content-Disposition", `attachment; filename="waf-event-groups.jsonl"`)
			enc := json.NewEncoder(w)
			for _, g := range decisions.groups(s, r.URL.Query()) {
				if err := enc.Encode(g); err != nil {
					log.Printf("group export cut short: %v", err)
					return
				}
			}
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="waf-events.jsonl"`)
		// The export holds what the list shows: without scanners when they are hidden.
		if r.URL.Query().Get("hide_scanners") == "1" {
			enc := json.NewEncoder(w)
			n := 0
			for _, ev := range decisions.read(s.Events()).rows {
				if !f.Matches(ev) || scannerEvent(ev) {
					continue
				}
				if f.Limit > 0 && n >= f.Limit {
					break
				}
				if err := enc.Encode(ev); err != nil {
					log.Printf("event export cut short: %v", err)
					return
				}
				n++
			}
			return
		}
		if err := s.Events().Export(w, f); err != nil {
			log.Printf("event export cut short: %v", err)
		}
	})
	mux.HandleFunc("/ui/api/events/", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/ui/api/events/")
		id, suggestions := strings.CutSuffix(id, "/suggestions")
		if strings.Contains(id, "/") {
			http.NotFound(w, r)
			return
		}
		ev, ok := s.Events().Get(id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if !suggestions {
			m, _ := ev.FirstRule()
			probes := decisions.read(s.Events()).probes
			row := eventRow{Event: ev, LimitText: ev.LimitExplanation(), Category: ev.Category(), Where: ev.Where(), Rule: m.RuleID, Mixed: ev.MixedAttack(), Strong: ev.StrongAttack(), Probe: probes[ev.ID], ClientName: s.Names().Name(ev.ClientIP)}
			if ev.ContentClass == "structured" && ev.LimitKind() == "fields" {
				v := s.FieldBudget(ev.Host, ev.Method, ev.Path)
				row.FieldBudget = &v
				row.LimitText = ev.LimitMeasurement()
			}
			service.JSON(w, row)
			return
		}
		if !s.Capabilities().RuleExclusions {
			http.Error(w, "Engine does not support scoped rule exclusions", 422)
			return
		}
		service.JSON(w, events.WidenOptions(ev, decisions.read(s.Events()).rows))
	})
	assets, _ := fs.Sub(web, "web")
	files := http.StripPrefix("/ui/", http.FileServer(http.FS(assets)))
	mux.HandleFunc("/ui/", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		if r.URL.Path == "/ui/" || r.URL.Path == "/ui/index.html" {
			b, _ := web.ReadFile("web/index.html")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, strings.ReplaceAll(string(b), "{{.csrfToken}}", html.EscapeString(r.Header.Get("X-Zoraxy-Csrf"))))
			return
		}
		files.ServeHTTP(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self' data:; base-uri 'self'; form-action 'self'; frame-ancestors 'self'")
		// Zoraxy's authenticated plugin proxy overwrites this header with the
		// session CSRF token. It is not an authentication boundary against local
		// processes; the plugin listens only on loopback.
		trusted := r.Header.Get("X-Zoraxy-Csrf")
		if trusted == "" || trusted == "missing-csrf-token" {
			http.Error(w, "Open this plugin through the authenticated Zoraxy UI", 403)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			echo := r.Header.Get("X-WAF-CSRF")
			if !sameCSRFToken(trusted, echo) {
				http.Error(w, "CSRF verification failed", 403)
				return
			}
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "JSON required", 415)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// sameCSRFToken compares the underlying gorilla/csrf session token. Its
// 64-byte wire format is a 32-byte mask followed by mask XOR session token;
// comparing masked strings directly rejects every real Zoraxy UI mutation.
func sameCSRFToken(trusted, echo string) bool {
	if echo == "" {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(trusted), []byte(echo)) == 1 {
		return true // Exact echo also supports the SDK's disposable dev server.
	}
	unmask := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(b) != 64 {
			return nil
		}
		for i := 0; i < 32; i++ {
			b[i] ^= b[i+32]
		}
		return b[:32]
	}
	a, b := unmask(trusted), unmask(echo)
	return a != nil && b != nil && subtle.ConstantTimeCompare(a, b) == 1
}

func safeConfigError(err error) string {
	// Validation strings contain configuration keys/IDs but not credentials.
	// Compilation/IO/remote errors are intentionally not returned to clients.
	var invalid config.ValidationError
	var meet service.ProfilesMeetError
	if errors.Is(err, errConflict) || errors.Is(err, service.ErrActivationRequired) || errors.Is(err, service.ErrProfileConflict) ||
		errors.As(err, &invalid) || errors.Is(err, config.ErrNotInHistory) || errors.As(err, &meet) {
		return err.Error()
	}
	return "check field limits, host identities, engine settings and exception scope/expiry; previous configuration remains active"
}
func method(w http.ResponseWriter, r *http.Request, want string) bool {
	if r.Method != want {
		w.Header().Set("Allow", want)
		http.Error(w, want+" required", 405)
		return false
	}
	return true
}
func filter(r *http.Request) (events.Filter, error) {
	q := r.URL.Query()
	kind := q.Get("limit_kind")
	if kind != "" && kind != "body" && kind != "fields" {
		return events.Filter{}, errors.New("Invalid limit kind")
	}
	f := events.Filter{LimitKind: kind, Host: q.Get("host"), Action: q.Get("action"), ClientIP: q.Get("client_ip"), Text: q.Get("text"), Method: q.Get("method"), PathPattern: q.Get("path_pattern"), Limit: 200}
	if f.PathPattern != "" && !pathscope.Valid(f.PathPattern) {
		return f, errors.New("Invalid path pattern")
	}
	if x := q.Get("id"); x != "" {
		if len(x) < 8 || len(x) > 64 || strings.Trim(x, "0123456789abcdef") != "" {
			return f, errors.New("Invalid event ID")
		}
		f.ID = x
	}
	f.Attacks = q.Get("attacks") == "1"
	switch f.Meaning = q.Get("means"); f.Meaning {
	case "", events.MeansAttack, events.MeansOwn, events.MeansLimit:
	default:
		return f, errors.New("Invalid kind of request")
	}
	if x := q.Get("category"); x != "" {
		if len(x) > 64 {
			return f, errors.New("Invalid attack type")
		}
		f.Category = x
	}
	if x := q.Get("first_rule"); x != "" {
		v, e := strconv.Atoi(x)
		if e != nil || v < 1 {
			return f, errors.New("Invalid rule ID")
		}
		f.FirstRule = v
	}
	if x := q.Get("rule_ids"); x != "" {
		parts := strings.Split(x, ",")
		if len(parts) > 100 {
			return f, errors.New("Too many rule IDs")
		}
		for _, p := range parts {
			id, err := strconv.Atoi(p)
			if err != nil || id < 1 {
				return f, errors.New("Invalid rule IDs")
			}
			f.RuleIDs = append(f.RuleIDs, id)
		}
	}
	if x := q.Get("rule_id"); x != "" {
		v, e := strconv.Atoi(x)
		if e != nil || v < 1 {
			return f, errors.New("Invalid rule ID")
		}
		f.RuleID = v
	}
	if x := q.Get("limit"); x != "" {
		v, e := strconv.Atoi(x)
		if e != nil || v < 1 || v > 10000 {
			return f, errors.New("Limit must be 1-10000")
		}
		f.Limit = v
	}
	if x := q.Get("since"); x != "" {
		v, e := time.Parse(time.RFC3339, x)
		if e != nil {
			return f, errors.New("Invalid since timestamp")
		}
		f.Since = v
	}
	if x := q.Get("until"); x != "" {
		v, e := time.Parse(time.RFC3339Nano, x)
		if e != nil {
			return f, errors.New("Invalid until timestamp")
		}
		f.Until = v
	}
	if x := q.Get("before"); x != "" {
		v, e := time.Parse(time.RFC3339Nano, x)
		if e != nil {
			return f, errors.New("Invalid before timestamp")
		}
		f.Before = v
	}
	if !f.Since.IsZero() && !f.Until.IsZero() && f.Since.After(f.Until) {
		return f, errors.New("Since must not be after until")
	}
	if !f.Since.IsZero() && !f.Before.IsZero() && !f.Since.Before(f.Before) {
		return f, errors.New("Since must be before the end of the period")
	}
	return f, nil
}
