package admin

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/history"
	"zoraxy-waf-plugin/internal/service"
	"zoraxy-waf-plugin/internal/tally"
)

// Summary feeds the overview: every number carries its window so the UI never
// shows a bare counter (today vs. 7-day average, rankings for a named period).
type Summary struct {
	GeneratedAt time.Time               `json:"generated_at"`
	Mode        string                  `json:"mode"`
	Engine      string                  `json:"engine"`
	Health      service.Health          `json:"health"`
	Stats       service.Stats           `json:"stats"`
	History     history.Summary         `json:"history"`
	Period      string                  `json:"period"`  // today | 7d | 30d
	Ranking     tally.Period            `json:"ranking"` // top lists of the period
	Protection  Protection              `json:"protection"`
	Exceptions  ExceptionStats          `json:"exceptions"`
	HostsOff    []string                `json:"hosts_off"`
	HostsReport []string                `json:"hosts_report"`
	HostsBlock  []string                `json:"hosts_block"`
	Learning    service.LearningSummary `json:"learning"`
	Uncovered   []string                `json:"uncovered"` // Zoraxy routes no tag sends through the WAF
}

// Protection is the status checklist: named, actionable checks; each check
// links to the tab that fixes it.
type Protection struct {
	Items []ProtectionItem `json:"items"`
}

type ProtectionItem struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Label  string `json:"label"`
	Hint   string `json:"hint,omitempty"`   // detail when not OK
	Action string `json:"action,omitempty"` // button label when not OK
	Info   bool   `json:"info,omitempty"`   // not OK, but possibly on purpose (shown neutral)
	Tab    string `json:"tab"`
}

type ExceptionStats struct {
	Active int `json:"active"` // before their expiry date, or without one
	// ExpiringSoon: expiry within WarnDays (the alert setting, 14 while off).
	ExpiringSoon int `json:"expiring_soon"`
	WarnDays     int `json:"warn_days"`
	Expired      int `json:"expired"`
	// ExpiredApply: expired exceptions still switch their rules off (setting
	// "expired exceptions: keep"); false: their rules apply again.
	ExpiredApply bool `json:"expired_apply"`
	Never        int  `json:"never"` // no expiry date
}

// Periods are the ranking windows the overview offers, in local days like
// the history counters (today, the last 7 and 30 days including today).
var Periods = map[string]int{"today": 1, "7d": 7, "30d": 30}

// periodRange returns [from, to) for a period name; unknown names mean 7d.
func periodRange(name string, now time.Time, loc *time.Location) (string, time.Time, time.Time) {
	days, ok := Periods[name]
	if !ok {
		name, days = "7d", 7
	}
	n := now.In(loc)
	midnight := time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, loc)
	return name, midnight.AddDate(0, 0, 1-days), midnight.AddDate(0, 0, 1)
}

func summarize(s *service.Service, now time.Time, loc *time.Location, period string) Summary {
	cfg := s.Current()
	health := s.Health()
	name, from, to := periodRange(period, now, loc)
	out := Summary{GeneratedAt: now, Mode: cfg.Mode, Engine: cfg.Engine, Health: health, Stats: s.Stats(),
		History: s.History().Summary(loc), Period: name, Ranking: s.Tally().Period(from, to, 5),
		HostsOff: []string{}, HostsReport: []string{}, HostsBlock: []string{}}
	out.Ranking.IPs = slices.Clone(out.Ranking.IPs)
	for i := range out.Ranking.IPs {
		out.Ranking.IPs[i].Name = s.Names().Name(out.Ranking.IPs[i].IP)
	}
	for host, h := range cfg.Hosts {
		switch h.Mode {
		case config.ModeOff:
			out.HostsOff = append(out.HostsOff, host)
		case config.ModeReport, config.ModeLearn:
			out.HostsReport = append(out.HostsReport, host)
		case config.ModeBlock:
			out.HostsBlock = append(out.HostsBlock, host)
		}
	}
	sort.Strings(out.HostsOff)
	sort.Strings(out.HostsReport)
	sort.Strings(out.HostsBlock)
	out.Exceptions.WarnDays = cfg.Alerts.ExpiryWarnDays()
	out.Exceptions.ExpiredApply = cfg.ExpiredExceptions == config.ExpiredKeep
	soon := now.Add(time.Duration(out.Exceptions.WarnDays) * 24 * time.Hour)
	for _, ex := range cfg.Exceptions {
		switch {
		case ex.NoExpiry:
			out.Exceptions.Active++
			out.Exceptions.Never++
		case ex.Expired(now):
			out.Exceptions.Expired++
		case !ex.ExpiresAt.After(soon): // the same boundary as the alert
			out.Exceptions.Active++
			out.Exceptions.ExpiringSoon++
		default:
			out.Exceptions.Active++
		}
	}
	rows, _ := s.HostStatuses(0) // cached route list; the overview never waits for Zoraxy
	out.Learning = service.SummarizeLearning(rows)
	out.Uncovered = []string{}
	for _, r := range rows {
		if r.InZoraxy && !r.Protected && !r.Disabled && !r.Wildcard {
			out.Uncovered = append(out.Uncovered, r.Host)
		}
	}
	out.Protection = protection(cfg, health, s.Events().Stats(), out, rows, now, loc)
	return out
}

func protection(cfg config.Config, h service.Health, feed events.Stats, sum Summary, rows []service.HostStatus, now time.Time, loc *time.Location) Protection {
	var items []ProtectionItem
	// add records one status line. A line that is not OK names the action
	// (button label) and the tab where the user does it.
	add := func(id string, ok bool, label, hint, action, tab string) {
		if ok {
			hint, action = "", ""
		}
		items = append(items, ProtectionItem{ID: id, OK: ok, Label: label, Hint: hint, Action: action, Tab: tab})
	}
	if h.Engine.OK {
		add("engine", true, "Engine ready", "", "", "settings")
	} else {
		add("engine", false, "Engine problem", h.Engine.Detail, "Settings", "settings")
	}
	// Hosts switched off have their own item; every count here is of the
	// hosts that are inspected.
	active := sum.Learning.Hosts - sum.Learning.Off
	switch {
	case (cfg.Mode == config.ModeBlock || cfg.Mode == config.ModeLearn) && sum.Learning.Hosts == 0:
		add("mode", false, "No host is inspected yet", "Add the WAF tag to a route in Zoraxy (HTTP Proxy). Hosts appear here with their first request.", "Hosts", "hosts")
	case sum.Learning.Hosts > 0 && active <= 0:
		add("mode", false, "Every host is switched off: nothing is inspected", "", "Hosts", "hosts")
	case cfg.Mode == config.ModeBlock && (sum.Learning.Learning > 0 || sum.Learning.Report > 0):
		// Default Block, but hosts learn or only report: count what really blocks.
		add("mode", false, fmt.Sprintf("%d of %d hosts block", sum.Learning.Blocking, active), hostMix(sum.Learning), "Hosts", "hosts")
	case cfg.Mode == config.ModeBlock:
		add("mode", true, "Blocking attacks", "", "", "settings")
	case cfg.Mode == config.ModeLearn:
		l := sum.Learning
		switch {
		case l.Open > 0:
			add("mode", false, plural(l.Open, "decision open", "decisions open"), "After learning ends, the host blocks once all decisions are made.", "Review decisions", "learning")
		case l.Report > 0:
			add("mode", false, fmt.Sprintf("%d of %d hosts block", l.Blocking, active), hostMix(l)+": report-only hosts never block", "Hosts", "hosts")
		case l.Blocking == active:
			add("mode", true, fmt.Sprintf("All %d hosts block", active), "", "", "learning")
		default:
			add("mode", true, fmt.Sprintf("Learning: %d of %d hosts block, no open decisions", l.Blocking, active), "", "", "learning")
		}
	case cfg.Mode == config.ModeReport && sum.Learning.Blocking > 0:
		add("mode", false, fmt.Sprintf("Report only by default: %d of %d hosts block", sum.Learning.Blocking, active), hostMix(sum.Learning), "Hosts", "hosts")
	case cfg.Mode == config.ModeReport:
		add("mode", false, "Report only: nothing is blocked",
			fmt.Sprintf("%d attacks in the last 7 days reached your sites.", sum.History.D7.AttacksPassed()), "Change default mode", "settings")
	default:
		if cfg.SetupRequired() {
			add("mode", false, "Inspection is off", "", "Turn on", "overview")
		} else {
			add("mode", false, "Inspection is off", "", "Change default mode", "settings")
		}
	}
	if len(sum.HostsOff) == 0 {
		add("hosts", true, "No host switched off", "", "", "hosts")
	} else {
		add("hosts", false, "Not inspected: "+strings.Join(sum.HostsOff, ", "), "", "Hosts", "hosts")
	}
	if n := len(sum.Uncovered); n > 0 {
		list := sum.Uncovered
		if n > 3 {
			list = append(append([]string{}, list[:3]...), fmt.Sprintf("+%d", n-3))
		}
		items = append(items, ProtectionItem{ID: "coverage", Label: "Not inspected (no WAF tag in Zoraxy): " + strings.Join(list, ", "), Action: "Hosts", Tab: "hosts", Info: true})
	}
	// Requests that reached a service partly inspected. File uploads longer
	// than the inspected prefix are expected and not listed here.
	// Named hosts with the most such requests first; the sum for hosts beyond
	// the per-hour cap ("other hosts") is no host and always comes last.
	var named []history.HostPartial
	others := 0
	for _, p := range sum.History.PartialH24 {
		if n := p.Fields + p.Body; n > 0 && p.Host == "" {
			others = int(n)
		} else if n > 0 {
			named = append(named, p)
		}
	}
	sort.SliceStable(named, func(i, j int) bool { return named[i].Fields+named[i].Body > named[j].Fields+named[j].Body })
	var gaps []string
	for i, p := range named {
		if i == 3 && len(named) > 4 { // at most four entries, and "more" always stands for at least two hosts
			gaps = append(gaps, fmt.Sprintf("%d more hosts", len(named)-3))
			break
		}
		gaps = append(gaps, fmt.Sprintf("%s (%d)", p.Host, p.Fields+p.Body))
	}
	other := others > 0
	if other {
		gaps = append(gaps, fmt.Sprintf("other hosts (%d)", others))
	}
	if n := len(gaps); n > 0 {
		hint := "These requests exceeded their field or JSON/form/XML inspection budget; what lies beyond that budget was not inspected. File uploads over the size limit are counted in the total but not listed here. The Hosts tab shows the numbers per host."
		if other {
			hint += fmt.Sprintf(" \"other hosts\" sums up hosts beyond the first %d in an hour.", history.MaxPartialHosts)
		}
		items = append(items, ProtectionItem{ID: "partial", Label: "Passed partly inspected in the last 24 hours: " + strings.Join(gaps, ", "),
			Hint: hint, Action: "Hosts", Tab: "hosts", Info: true})
	}
	// Only shown when Zoraxy does not deliver the body the WAF is set to inspect.
	if h.BodiesMissing > 0 {
		add("bodies", false, "Request bodies are not inspected",
			"Zoraxy sends no request bodies to the WAF. Update Zoraxy to a version that passes request bodies to plugins, then restart it.", "", "settings")
	} else if h.ZoraxyBodyKB > 0 {
		add("bodies", false, fmt.Sprintf("Zoraxy sends only %d KiB of each request body", h.ZoraxyBodyKB),
			"Zoraxy reads the body size when it starts. Restart Zoraxy to use the size from the settings.", "", "settings")
	}
	ex, within := sum.Exceptions, " within "+plural(sum.Exceptions.WarnDays, "day", "days")
	switch {
	case ex.Expired > 0:
		label := plural(ex.Expired, "expired exception", "expired exceptions")
		hint := "Expired: the rules apply again. Extend or remove them."
		if ex.ExpiredApply {
			label = plural(ex.Expired, "expired exception still applies", "expired exceptions still apply")
			hint = "Past their expiry date. Extend them, let them never expire, or remove them."
		}
		if ex.ExpiringSoon > 0 {
			label += ", " + plural(ex.ExpiringSoon, "expires", "expire") + within
		}
		add("exceptions", false, label, hint, "Exceptions", "exceptions")
	case ex.ExpiringSoon > 0:
		hint := "The rules apply again afterwards. Extend them if they are still needed."
		if ex.ExpiredApply {
			hint = "They keep applying afterwards and are marked for review. Extend them if they are still needed."
		}
		add("exceptions", false, plural(ex.ExpiringSoon, "exception expires", "exceptions expire")+within, hint, "Exceptions", "exceptions")
	default:
		label := "No exception expires" + within
		if ex.Never > 0 {
			label += " · " + plural(ex.Never, "never expires", "never expire")
		}
		add("exceptions", true, label, "", "", "exceptions")
	}
	// Hosts that start blocking within a week: the moment legitimate traffic
	// the learning period missed would be rejected. A host with open findings
	// is held in learning when its period ends (LearningTick graduates only
	// hosts without one), so it gets its own line instead of a false warning.
	var soon, held []string
	type start struct {
		host string
		at   time.Time
		open int
	}
	var starts, holds []start
	for _, r := range rows {
		if l := r.Learning; l != nil && (l.State == "learning" || l.State == "ready") && l.Until.After(now) && l.Until.Before(now.Add(7*24*time.Hour)) {
			if l.Open > 0 {
				holds = append(holds, start{r.Host, l.Until, l.Open})
			} else {
				starts = append(starts, start{r.Host, l.Until, 0})
			}
		}
	}
	list := func(in []start, withOpen bool) []string {
		sort.Slice(in, func(i, j int) bool { return in[i].at.Before(in[j].at) })
		var out []string
		for i, st := range in {
			if i == 3 {
				out = append(out, fmt.Sprintf("+%d", len(in)-3))
				break
			}
			s := st.host + " " + st.at.In(loc).Format("2 Jan 15:04")
			if withOpen {
				s += fmt.Sprintf(" (%d open)", st.open)
			}
			out = append(out, s)
		}
		return out
	}
	soon, held = list(starts, false), list(holds, true)
	if len(soon) > 0 {
		items = append(items, ProtectionItem{ID: "blockstart", Label: "Starts blocking within 7 days: " + strings.Join(soon, ", "), Action: "Learning", Tab: "learning", Info: true})
	}
	if len(held) > 0 {
		items = append(items, ProtectionItem{ID: "learnhold", Label: "Waiting for decisions before blocking: " + strings.Join(held, ", "), Action: "Learning", Tab: "learning", Info: true})
	}
	// A newer catalogue profile is never applied on its own.
	var updates []string
	for _, r := range rows {
		for _, p := range r.AppliedProfiles {
			if p.UpdateAvailable {
				updates = append(updates, p.Name+" on "+r.Host)
			}
		}
	}
	if len(updates) > 0 {
		items = append(items, ProtectionItem{ID: "profiles", Label: "Newer profile version: " + strings.Join(updates, ", "), Action: "Hosts", Tab: "hosts", Info: true})
	}
	if sum.History.StorageError != "" {
		add("history", false, "Request history is not being saved", sum.History.StorageError, "Settings", "settings")
	} else if sum.History.RecoveredFile != "" {
		add("history", false, "Earlier request history needs recovery", "The unreadable file was preserved as "+sum.History.RecoveredFile+". Current counts started afresh; earlier totals are not included.", "Settings", "settings")
	}
	if feed.WriteErrors == 0 && feed.Dropped == 0 {
		add("feed", true, "Event log healthy", "", "", "settings")
	} else {
		add("feed", false, fmt.Sprintf("Event log: %d dropped, %d write errors", feed.Dropped, feed.WriteErrors), "Check the disk space of the Zoraxy host.", "Settings", "settings")
	}
	return Protection{Items: items}
}

// plural formats "1 thing" or "n things".
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Widget is the compact card Zoraxy renders on its own status page (IntroSpect
// DashboardWidget). Generic shape: the core knows nothing about WAFs.
type Widget struct {
	Title    string         `json:"title"`
	State    string         `json:"state"` // ok | warn | off
	Headline string         `json:"headline"`
	Sub      string         `json:"sub"`
	Metrics  []WidgetMetric `json:"metrics"`
	Bars     []WidgetBar    `json:"bars"`
	Spark    []int          `json:"spark"` // attacks per hour, last 24 h, oldest first
}

type WidgetMetric struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Note  string `json:"note,omitempty"`
}

type WidgetBar struct {
	Label string `json:"label"`
	Value int    `json:"value"`
}

// hostMix names the inspected hosts that learn or only report, e.g. "2 learning, 1 report only".
func hostMix(l service.LearningSummary) string {
	var p []string
	for _, x := range []struct {
		n    int
		what string
	}{{l.Learning, "learning"}, {l.Report, "report only"}} { // hosts switched off have their own item
		if x.n > 0 {
			p = append(p, fmt.Sprintf("%d %s", x.n, x.what))
		}
	}
	return strings.Join(p, ", ")
}

func widget(sum Summary) Widget {
	w := Widget{Title: "Zoraxy WAF", State: "warn", Metrics: []WidgetMetric{}, Bars: []WidgetBar{}, Spark: []int{}}
	hist := sum.History
	L := sum.Learning
	active := L.Hosts - L.Off // hosts switched off are not counted as unprotected
	switch {
	case !sum.Health.Engine.OK:
		w.Headline = "Engine problem"
	case L.Hosts == 0 && (sum.Mode == config.ModeBlock || sum.Mode == config.ModeLearn):
		w.Headline = "No host is inspected yet"
	case active > 0 && L.Blocking == active:
		w.State, w.Headline = "ok", "Blocking attacks"
	case L.Blocking > 0:
		w.Headline = fmt.Sprintf("%d of %d hosts block", L.Blocking, active)
		if L.Learning > 0 {
			w.Headline = "Learning: " + w.Headline
		}
	case L.Learning > 0:
		w.Headline = "Learning: nothing is blocked yet"
	case L.Report > 0 || L.Hosts == 0 && sum.Mode == config.ModeReport:
		w.Headline = "Report only (never blocks)"
	default:
		w.State, w.Headline = "off", "Inspection off"
	}
	w.Sub = sum.Health.EngineName
	if sum.Health.Engine.RuleSet != "" {
		w.Sub += " · " + sum.Health.Engine.RuleSet
	}
	if n := len(sum.Uncovered); n > 0 {
		w.Sub += fmt.Sprintf(" · %d route%s without WAF tag", n, map[bool]string{true: "", false: "s"}[n == 1])
	}
	avg := "no 7-day reference yet"
	if hist.UsualDays > 0 {
		avg = fmt.Sprintf("usually %.1f per day (last %d full days)", hist.UsualDay, hist.UsualDays)
	}
	if n := hist.Today.AttacksPassed(); n > 0 {
		avg = fmt.Sprintf("%d not blocked (learning or report only) · %s", n, avg)
	}
	w.Metrics = append(w.Metrics,
		WidgetMetric{Label: "Attacks from outside today", Value: strconv.FormatUint(hist.Today.Attacks(), 10), Note: avg},
		WidgetMetric{Label: "From your network (24 h)", Value: strconv.FormatUint(hist.H24.Own, 10), Note: "flagged by a rule, usually your own apps"},
		WidgetMetric{Label: "Over a limit (24 h)", Value: strconv.FormatUint(hist.H24.Limited, 10), Note: "too large or too slow, no attack found"},
		WidgetMetric{Label: "Not fully inspected (24 h)", Value: strconv.FormatUint(hist.H24.NotFullyInspected(), 10), Note: "engine errors, overload, passed partly inspected"})
	for i, c := range sum.Ranking.Categories {
		if i == 4 {
			break
		}
		w.Bars = append(w.Bars, WidgetBar{Label: c.Key, Value: int(c.Count)})
	}
	for _, p := range hist.Hours {
		w.Spark = append(w.Spark, int(p.Attacks()))
	}
	return w
}
