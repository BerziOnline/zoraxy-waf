package admin

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/history"
	"zoraxy-waf-plugin/internal/service"
	"zoraxy-waf-plugin/internal/tally"
)

// A report answers three questions for a closed period without opening the
// UI: did the protection run, is anything to do, did the situation change.
// It never contains values from requests (query, body, headers).

//go:embed report.html
var reportFS embed.FS

var reportPage = template.Must(template.New("report.html").Funcs(template.FuncMap{"n": num, "est": estimate, "delta": delta, "ips": ipCount, "seen": seen, "add": func(a, b uint64) uint64 { return a + b }, "day": func(t time.Time) string { return t.Format("2 Jan 2006") }}).ParseFS(reportFS, "report.html"))

type report struct {
	Title            string
	Kind             string
	From, To         time.Time // [From, To)
	Generated        time.Time
	Status           string
	Todo             []ProtectionItem
	Notes            []ProtectionItem // informational, no action needed
	Counts           history.Counts
	Prev             *history.Counts // nil: no comparison (period before the counters started)
	Ranking          tally.Period
	Incomplete       bool // rankings start after From (aggregates are newer)
	CountsIncomplete bool
	CountsSince      time.Time
	Changes          []string
	More             int // changes not listed
}

// reportKinds are the periods a report can cover.
var reportKinds = map[string]string{"weekly": "Weekly report", "monthly": "Monthly report", "7d": "Last 7 days (today until now)", "30d": "Last 30 days (today until now)"}

// reportPeriod returns [from, to) and the comparison period for a kind.
func reportPeriod(kind string, now time.Time, loc *time.Location) (from, to, prevFrom time.Time, prev bool) {
	n := now.In(loc)
	midnight := time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, loc)
	switch kind {
	case "weekly": // the last full week, Monday to Monday
		monday := midnight.AddDate(0, 0, -((int(n.Weekday()) + 6) % 7))
		return monday.AddDate(0, 0, -7), monday, monday.AddDate(0, 0, -14), true
	case "monthly": // the last full calendar month; no comparison (data is kept 33 days)
		first := time.Date(n.Year(), n.Month(), 1, 0, 0, 0, 0, loc)
		return first.AddDate(0, -1, 0), first, time.Time{}, false
	case "30d":
		return midnight.AddDate(0, 0, -29), midnight.AddDate(0, 0, 1), time.Time{}, false
	default: // 7d, today included like the overview; no comparison, an unfinished day against seven full ones would mislead
		return midnight.AddDate(0, 0, -6), midnight.AddDate(0, 0, 1), time.Time{}, false
	}
}

func buildReport(s *service.Service, kind string, now time.Time, loc *time.Location) report {
	if _, ok := reportKinds[kind]; !ok {
		kind = "7d"
	}
	from, to, prevFrom, hasPrev := reportPeriod(kind, now, loc)
	cfg := s.Current()
	sum := summarize(s, now, loc, "7d")
	r := report{Kind: kind, From: from, To: to, Generated: now.In(loc), Counts: s.History().Window(from, to), Ranking: s.Tally().Period(from, to, 5)}
	last := to.AddDate(0, 0, -1)
	r.Title = fmt.Sprintf("%s, %s – %s", reportKinds[kind], from.Format("2 Jan"), last.Format("2 Jan 2006"))
	// Compare only with a period the counters covered completely.
	if since, err := time.Parse(time.RFC3339, sum.History.Since); hasPrev && err == nil && !since.After(prevFrom) && sum.History.StorageError == "" {
		c := s.History().Window(prevFrom, from)
		r.Prev = &c
	}
	r.Incomplete = r.Ranking.Since.IsZero() || r.Ranking.Since.After(from)
	r.CountsSince, _ = time.Parse(time.RFC3339, sum.History.Since)
	r.CountsIncomplete = r.CountsSince.IsZero() || r.CountsSince.After(from) || sum.History.StorageError != ""
	r.Status = reportStatus(sum, r.Counts, loc)
	// Info items need no action ("starts blocking within 7 days"): notes, not to-dos.
	for _, it := range sum.Protection.Items {
		switch {
		case it.OK:
		case it.Info:
			r.Notes = append(r.Notes, it)
		default:
			r.Todo = append(r.Todo, it)
		}
	}
	// Select one representative per tuple in one pass through period records.
	// The shared evidence index is rebuilt only when the event generation changes.
	selected := map[service.BudgetKey]events.Event{}
	order := []service.BudgetKey{}
	for _, ev := range s.Events().List(events.Filter{Since: from, Until: to, LimitKind: "fields"}) {
		if ev.ContentClass != "structured" || !ev.Time.Before(to) {
			continue
		}
		key := service.BudgetEventKey(ev)
		old, ok := selected[key]
		if !ok {
			order = append(order, key)
		}
		if !ok || max(ev.BodyFields, ev.URLFields) > max(old.BodyFields, old.URLFields) || max(ev.BodyFields, ev.URLFields) == max(old.BodyFields, old.URLFields) && (ev.BodyCut || ev.CountsIncomplete) {
			selected[key] = ev
		}
	}
	representatives := make([]events.Event, 0, len(order))
	for _, key := range order {
		representatives = append(representatives, selected[key])
	}
	budgets := s.FieldBudgetsForEvents(representatives)
	open := 0
	for _, key := range order {
		v, ok := budgets[key]
		if !ok || !v.Checking || v.Existing >= v.N {
			continue
		}
		open++
		if open > 20 {
			continue
		}
		ev := selected[key]
		r.Todo = append(r.Todo, ProtectionItem{ID: "field-budget", Label: ev.Host + " · " + ev.Method + " " + ev.Path, Hint: ev.LimitExplanation(&v.Suggestion), Action: v.Label(), Tab: "events"})
	}
	if note, ok := clientPauses(s.Events().List(events.Filter{Since: from, Until: to, LimitKind: "body_wait"}), cfg.Alerts.Report.ShortIPs); ok {
		r.Notes = append(r.Notes, note)
	}
	if open > 20 {
		r.Notes = append(r.Notes, ProtectionItem{ID: "field-budget-more", Label: fmt.Sprintf("%d more paths have an open field-budget suggestion; review their requests in WAF → Events.", open-20), Info: true})
	}
	if changes, err := s.Changes(500); err == nil {
		for _, e := range changes {
			if e.Time.Before(from) || !e.Time.Before(to) {
				continue
			}
			if len(r.Changes) == 12 {
				r.More++
				continue
			}
			r.Changes = append(r.Changes, e.Time.In(loc).Format("2 Jan 15:04")+" · "+changeText(e))
		}
	}
	// Every time in the report in the report's zone, like its period.
	r.Ranking.IPs = slices.Clone(r.Ranking.IPs)
	for i := range r.Ranking.IPs {
		r.Ranking.IPs[i].First, r.Ranking.IPs[i].Last = r.Ranking.IPs[i].First.In(loc), r.Ranking.IPs[i].Last.In(loc)
	}
	r.Ranking.Since = r.Ranking.Since.In(loc)
	if cfg.Alerts.Report.ShortIPs {
		r.Ranking.IPs = mergeShortIPs(r.Ranking.IPs)
	}
	return r
}

// clientPauses sums the requests blocked because the client stopped sending
// the body. They send no single notice (only a wave of them warns), so the
// report names hosts and clients.
func clientPauses(list []events.Event, short bool) (ProtectionItem, bool) {
	hosts, ips := map[string]int{}, map[string]int{}
	total := 0
	for _, ev := range list {
		if ev.Action != events.ActionBlocked {
			continue
		}
		total++
		hosts[ev.Host]++
		ip := ev.ClientIP
		if short {
			ip = shortIP(ip)
		}
		ips[ip]++
	}
	if total == 0 {
		return ProtectionItem{}, false
	}
	top := func(m map[string]int, n int, line func(string, int) string, rest string) string {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] || m[keys[i]] == m[keys[j]] && keys[i] < keys[j] })
		var out []string
		for _, k := range keys[:min(n, len(keys))] {
			out = append(out, line(k, m[k]))
		}
		text := strings.Join(out, ", ")
		if len(keys) > n {
			text += fmt.Sprintf(" and %d more %s", len(keys)-n, rest)
		}
		return text
	}
	requests := "requests"
	if total == 1 {
		requests = "request"
	}
	label := fmt.Sprintf("Client pauses: %d %s blocked because the client stopped sending the body (%s), from %s. Usually slow or interrupted connections; nothing to do.", total, requests,
		top(hosts, 3, func(h string, c int) string { return fmt.Sprintf("%s %d", h, c) }, "hosts"),
		top(ips, 3, func(ip string, c int) string { return fmt.Sprintf("%s (%d)", ip, c) }, "addresses"))
	return ProtectionItem{ID: "client-pauses", Label: label, Info: true, Tab: "events"}, true
}

// mergeShortIPs shortens every IP to its network and merges IPs that end up
// in the same network into one line, so a network is never listed twice.
func mergeShortIPs(rows []tally.IPRow) []tally.IPRow {
	var out []tally.IPRow
	at := map[string]int{}
	union := func(a, b []string) []string {
		for _, x := range b {
			if !slices.Contains(a, x) {
				a = append(a, x)
			}
		}
		return a
	}
	for _, ip := range rows {
		ip.IP = shortIP(ip.IP)
		i, ok := at[ip.IP]
		if !ok {
			at[ip.IP] = len(out)
			ip.Hosts, ip.Categories = slices.Clone(ip.Hosts), slices.Clone(ip.Categories)
			out = append(out, ip)
			continue
		}
		m := &out[i]
		m.Count += ip.Count
		m.Over += ip.Over
		m.Hosts, m.Categories = union(m.Hosts, ip.Hosts), union(m.Categories, ip.Categories)
		if m.Country != ip.Country {
			m.Country = ""
		}
		if ip.First.Before(m.First) {
			m.First = ip.First
		}
		if ip.Last.After(m.Last) {
			m.Last = ip.Last
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Count > out[b].Count })
	return out
}

func reportStatus(sum Summary, c history.Counts, loc *time.Location) string {
	var parts []string
	if !sum.Health.Engine.OK {
		parts = append(parts, "Engine problem: "+sum.Health.Engine.Detail+".")
	}
	L := sum.Learning
	if L.Hosts > 0 {
		hosts := fmt.Sprintf("%d of %d hosts block", L.Blocking, L.Hosts)
		if L.Learning > 0 {
			hosts += fmt.Sprintf(", %d learning", L.Learning)
			if L.NextHost != "" && L.NextAt.After(time.Now()) {
				hosts += fmt.Sprintf(" (first to block: %s, %s)", L.NextHost, L.NextAt.In(loc).Format("2 Jan 15:04"))
			}
		}
		if L.Report > 0 {
			hosts += fmt.Sprintf(", %d report only", L.Report)
		}
		if L.Off > 0 {
			hosts += fmt.Sprintf(", %d off", L.Off)
		}
		parts = append(parts, "Now: "+hosts+".")
	} else {
		parts = append(parts, "Now: no host is inspected (no Zoraxy route with the WAF tag has had traffic yet).")
	}
	switch n := c.NotFullyInspected(); {
	case c.Total() == 0:
		parts = append(parts, "In this period: no inspected requests recorded.")
	case n > 0:
		parts = append(parts, fmt.Sprintf("In this period: %s requests were not fully inspected (engine errors, overload, or passed with fields or a body behind a limit).", num(n)))
	default:
		parts = append(parts, "Among recorded requests in this period: no engine errors or overload, and none reached its service partly inspected.")
	}
	return strings.Join(parts, " ")
}

// changeText is one line of the change log: the plugin's own note, else the
// fields that changed.
func changeText(e config.PublicHistoryEntry) string {
	if e.Note != "" {
		return e.Note
	}
	var f []string
	seen := map[string]bool{}
	for _, c := range e.Changes {
		t := describeChange(c)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		f = append(f, t)
	}
	if len(f) > 3 {
		f = append(f[:3], fmt.Sprintf("%d more", len(f)-3))
	}
	if len(f) == 0 {
		return fmt.Sprintf("revision %d", e.Revision)
	}
	return strings.Join(f, "; ")
}

var modeNames = map[string]string{"off": "off", "learn": "learn, then block", "report": "report only", "block": "block", "inherit": "default mode"}
var hostField = regexp.MustCompile(`^hosts\.(.+)\.(mode|methods|max_body_kb|body_timeout_ms|paranoia_level|max_fields|field_overflow|profiles|dismissed_profiles)$`)

// describeChange says what a configuration change means, like the change
// list in the admin UI; internal fields say nothing to a reader.
func describeChange(c config.Change) string {
	plain := func(v string) string { return strings.Trim(v, `"`) }
	mode := func(v string) string {
		if n, ok := modeNames[plain(v)]; ok {
			return n
		}
		return plain(v)
	}
	switch f := c.Field; {
	case f == "revision" || f == "schema_version" || f == "learning.activated_at" || f == "hosts" || f == "alerts":
		return ""
	case f == "mode":
		return "default mode: " + mode(c.To)
	case f == "field_overflow":
		return "field overflow: " + fieldPolicyName(plain(c.To))
	case f == "learning.days":
		return "learning period: " + plain(c.To) + " days"
	case f == "gc_target":
		return "speed level: " + plain(c.To)
	case f == "fail_closed":
		if c.To == "true" {
			return "failed inspections: reject (503)"
		}
		return "failed inspections: let through"
	case f == "invert_failure_hosts":
		return "failure handling per host"
	case f == "alerts.enabled":
		if c.To == "true" {
			return "alerts on"
		}
		return "alerts off"
	case f == "alerts.sinks":
		return "alert receivers"
	case strings.HasPrefix(f, "alerts.smtp"):
		return "mail server for alerts"
	case f == "expired_exceptions":
		if plain(c.To) == config.ExpiredKeep {
			return "expired exceptions: keep applying, marked for review"
		}
		return "expired exceptions: stop applying"
	case strings.HasPrefix(f, "alerts."):
		return "alert settings"
	case strings.HasPrefix(f, "exceptions"):
		return "exceptions"
	case fieldLabel[f] != "":
		return fieldLabel[f] + ": " + plain(c.To) + fieldUnit[f]
	}
	if m := hostField.FindStringSubmatch(c.Field); m != nil {
		switch m[2] {
		case "mode":
			if c.To == "" || c.To == "null" {
				return m[1] + ": own settings removed"
			}
			return m[1] + ": " + mode(c.To)
		case "field_overflow":
			return m[1] + ": " + fieldPolicyName(plain(c.To))
		case "methods":
			return m[1] + ": allowed methods"
		case "profiles", "dismissed_profiles":
			return m[1] + ": service profile"
		}
		if c.To == "" || c.To == "null" || c.To == "0" {
			return m[1] + ": " + fieldLabel[m[2]] + " as globally set"
		}
		return m[1] + ": " + fieldLabel[m[2]] + ": " + plain(c.To) + fieldUnit[m[2]]
	}
	if m := hostEntry.FindStringSubmatch(c.Field); m != nil {
		if c.To == "" || c.To == "null" {
			return m[1] + ": own settings removed"
		}
		return m[1] + ": own settings"
	}
	return "settings"
}

var hostEntry = regexp.MustCompile(`^hosts\.([^.]+(?:\.[^.]+)*)$`)

// Plain names and units for numeric settings, as in the settings form.
func fieldPolicyName(s string) string {
	switch s {
	case "block_notify":
		return "reject overflow and report"
	case "prefix_notify":
		return "inspect the first fields and report"
	default:
		return "global field policy"
	}
}

var fieldLabel = map[string]string{"max_fields": "fields inspected per source", "max_body_kb": "body inspection limit", "body_timeout_ms": "inspection timeout", "paranoia_level": "paranoia level", "max_concurrent": "parallel inspections"}
var fieldUnit = map[string]string{"max_body_kb": " KiB", "body_timeout_ms": " ms"}

func shortIP(ip string) string {
	p := net.ParseIP(ip)
	switch {
	case p == nil:
		return ip
	case p.To4() != nil:
		return (&net.IPNet{IP: p.To4().Mask(net.CIDRMask(24, 32)), Mask: net.CIDRMask(24, 32)}).String()
	default:
		return (&net.IPNet{IP: p.Mask(net.CIDRMask(48, 128)), Mask: net.CIDRMask(48, 128)}).String()
	}
}

func num(v uint64) string {
	s := strconv.FormatUint(v, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// seen is when an IP was active: one time when first and last share a minute.
func seen(first, last time.Time) string {
	if last.Sub(first) < time.Minute {
		return first.Format("2 Jan 15:04")
	}
	return first.Format("2 Jan 15:04") + " – " + last.Format("2 Jan 15:04")
}

// delta formats the change against the comparison period.
func delta(cur, prev uint64) string {
	switch {
	case prev == cur:
		return "no change"
	case prev == 0:
		return "new"
	}
	pct := (float64(cur) - float64(prev)) / float64(prev) * 100
	return fmt.Sprintf("%+.0f %%", pct)
}

// ipCount reads "1 IP", "12 IPs" or "256+ IPs" (the sample was full).
func ipCount(r tally.Row) string {
	s := strconv.Itoa(r.IPs)
	if r.IPsCapped {
		s += "+"
	}
	if r.IPs == 1 && !r.IPsCapped {
		return s + " IP"
	}
	return s + " IPs"
}

// estimate prints a ranking count; "≤" when it may include the count of
// entries it replaced (see tally.keyStat).
func estimate(count, over uint64) string {
	if over > 0 {
		return "≤ " + num(count)
	}
	return num(count)
}

// Estimated reports a ranking with such counts, or with more IPs than kept.
func (r report) Estimated() bool {
	rk := r.Ranking
	for _, rows := range [][]tally.Row{rk.Hosts, rk.Rules, rk.Categories, rk.Countries} {
		for _, x := range rows {
			if x.Over > 0 {
				return true
			}
		}
	}
	for _, x := range rk.IPs {
		if x.Over > 0 {
			return true
		}
	}
	return rk.MoreIPs
}

// rowText lists a ranking in one line; rules carry their text instead of an
// IP count (rules are not counted per IP).
// quoted shows the keys as code: host names can come from the request.
func quoted(rows []tally.Row) []tally.Row {
	out := slices.Clone(rows)
	for i := range out {
		out[i].Key = alerts.Code(out[i].Key)
	}
	return out
}

func rowText(rows []tally.Row, rules bool) string {
	var out []string
	for _, r := range rows {
		if rules {
			out = append(out, fmt.Sprintf("%s %s **%s**", r.Key, r.Label, estimate(r.Count, r.Over)))
		} else {
			out = append(out, fmt.Sprintf("%s **%s** (%s)", r.Key, estimate(r.Count, r.Over), ipCount(r)))
		}
	}
	return strings.Join(out, " · ")
}

// More* count the attacks a top list leaves out.
func (r report) MoreHosts() uint64 {
	return rest(r.Ranking.Attacks, r.Ranking.Hosts, func(x tally.Row) uint64 { return x.Count })
}
func (r report) MoreRules() uint64 {
	return rest(r.Ranking.Attacks, r.Ranking.Rules, func(x tally.Row) uint64 { return x.Count })
}
func (r report) MoreIPs() uint64 {
	return rest(r.Ranking.Attacks, r.Ranking.IPs, func(x tally.IPRow) uint64 { return x.Count })
}

func rest[T any](total uint64, rows []T, count func(T) uint64) uint64 {
	var shown uint64
	for _, r := range rows {
		shown += count(r)
	}
	if shown >= total {
		return 0
	}
	return total - shown
}

// markdown is the report as receivers show it (Mattermost, Slack).
func (r report) markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s**\n%s\n", r.Title, r.Status)
	if r.CountsIncomplete {
		b.WriteString("Request counters do not cover this whole period.")
		if r.CountsSince.After(r.From) {
			fmt.Fprintf(&b, " Recorded since %s.", r.CountsSince.Format("2 Jan 2006 15:04"))
		}
		b.WriteString(" Missing records are not evidence of complete inspection.\n")
	}
	item := func(t ProtectionItem) {
		if t.Hint != "" {
			fmt.Fprintf(&b, "- %s · %s\n", t.Label, t.Hint)
		} else {
			fmt.Fprintf(&b, "- %s\n", t.Label)
		}
	}
	if len(r.Todo) > 0 {
		b.WriteString("\n**To do now**\n")
		for _, t := range r.Todo {
			item(t)
		}
	}
	if len(r.Notes) > 0 {
		b.WriteString("\n**Notes**\n")
		for _, t := range r.Notes {
			item(t)
		}
	}
	c := r.Counts
	b.WriteString("\n| | This period |")
	if r.Prev != nil {
		b.WriteString(" Change |")
	}
	b.WriteString("\n|---|---:|")
	if r.Prev != nil {
		b.WriteString("---:|")
	}
	b.WriteString("\n")
	line := func(name string, cur, prev uint64) {
		fmt.Fprintf(&b, "| %s | %s |", name, num(cur))
		if r.Prev != nil {
			fmt.Fprintf(&b, " %s |", delta(cur, prev))
		}
		b.WriteString("\n")
	}
	var p history.Counts
	if r.Prev != nil {
		p = *r.Prev
	}
	line("Attacks", c.Attacks(), p.Attacks())
	line("Blocked", c.Blocked, p.Blocked)
	line("Not blocked (learning, report only)", c.WouldBlock, p.WouldBlock)
	line("Not fully inspected", c.NotFullyInspected(), p.NotFullyInspected())
	line("Requests recorded", c.Total(), p.Total())
	rk := r.Ranking
	if rk.Attacks > 0 {
		more := func(n uint64, what string) string {
			if n == 0 {
				return ""
			}
			return fmt.Sprintf(" · + %s %s", num(n), what)
		}
		b.WriteString("\n")
		// An empty list (CrowdSec names no rules) gets no line, not "+ all from other rules".
		if len(rk.Categories) > 0 {
			fmt.Fprintf(&b, "**Attack types:** %s\n", rowText(rk.Categories, false))
		}
		if len(rk.Hosts) > 0 {
			fmt.Fprintf(&b, "**Top targets:** %s%s\n", rowText(quoted(rk.Hosts), false), more(r.MoreHosts(), "on other hosts"))
		}
		if len(rk.Rules) > 0 {
			fmt.Fprintf(&b, "**Top rules:** %s%s\n", rowText(rk.Rules, true), more(r.MoreRules(), "from other rules"))
		}
		if len(rk.IPs) > 0 {
			b.WriteString("**Top sources**\n")
		}
		for _, ip := range rk.IPs {
			s := alerts.Code(ip.IP)
			if ip.Country != "" {
				s += " (" + ip.Country + ")"
			}
			hosts := make([]string, len(ip.Hosts))
			for i, h := range ip.Hosts {
				hosts[i] = alerts.Code(h)
			}
			fmt.Fprintf(&b, "- %s **%s** · %s · %s\n", s, estimate(ip.Count, ip.Over), strings.Join(hosts, ", "), strings.Join(ip.Categories, ", "))
		}
		if m := r.MoreIPs(); m > 0 {
			fmt.Fprintf(&b, "- + %s from other IPs\n", num(m))
		}
		if len(rk.Countries) > 0 {
			fmt.Fprintf(&b, "**Top countries:** %s\n", rowText(rk.Countries, false))
		}
		if r.Incomplete && !rk.Since.IsZero() {
			fmt.Fprintf(&b, "_Rankings on record since %s._\n", rk.Since.Format("2 Jan"))
		}
		if r.Estimated() {
			b.WriteString("_≤: at most. Only the 200 largest entries per list and day are counted exactly._\n")
		}
	}
	if len(r.Changes) > 0 {
		b.WriteString("\n**Changes to the protection**\n")
		for _, l := range r.Changes {
			fmt.Fprintf(&b, "- %s\n", l)
		}
		if r.More > 0 {
			fmt.Fprintf(&b, "- and %d more\n", r.More)
		}
	}
	return b.String()
}

func (r report) fields() map[string]string {
	c := r.Counts
	return map[string]string{"from": r.From.UTC().Format(time.RFC3339), "to": r.To.UTC().Format(time.RFC3339), "attacks": fmt.Sprint(c.Attacks()), "blocked": fmt.Sprint(c.Blocked),
		"would_block": fmt.Sprint(c.WouldBlock), "not_fully_inspected": fmt.Sprint(c.NotFullyInspected()), "requests": fmt.Sprint(c.Total()), "todo": fmt.Sprint(len(r.Todo))}
}

func registerReports(mux *http.ServeMux, s *service.Service) {
	mux.HandleFunc("/ui/report", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := reportPage.Execute(w, buildReport(s, r.URL.Query().Get("period"), time.Now(), time.Local)); err != nil {
			http.Error(w, "report failed", 500)
		}
	})
	mux.HandleFunc("/ui/api/report/send", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		var req struct {
			Period string `json:"period"`
		}
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req)
		rep := buildReport(s, req.Period, time.Now(), time.Local)
		delivery, err := s.Alerts().ReportToTargets(r.Context(), rep.Title, rep.markdown(), rep.fields(), nil, nil)
		if delivery.Sent == 0 {
			if err == nil {
				err = errors.New("no receiver accepted the report")
			}
			http.Error(w, err.Error(), 502)
			return
		}
		failed := ""
		if err != nil {
			failed = err.Error()
		}
		// Counts are delivery destinations (each e-mail address or webhook),
		// not receiver groups. Both counts come from the same delivery snapshot.
		service.JSON(w, map[string]any{"stats": s.Alerts().Stats(), "sent": delivery.Sent, "total": delivery.Total,
			"receivers": delivery.Receivers, "count_unit": "address_or_webhook", "error": failed})
	})
}

// reportState records accepted destinations. Weekly/Monthly/Sent are read only
// during migration from old, sink-wide state files; new state uses opaque keys.
type reportState struct {
	Version     int                  `json:"delivery_version,omitempty"`
	Delivered   map[string]time.Time `json:"delivered,omitempty"` // "weekly/<target key>" → period start
	Weekly      time.Time            `json:"weekly,omitzero"`
	Monthly     time.Time            `json:"monthly,omitzero"`
	Sent        map[string]time.Time `json:"sent,omitempty"` // legacy "weekly/<sink id>"
	loadBlocked bool                 // never write or send from a journal that failed startup validation
	dirty       bool                 // accepted in memory, not durably recorded yet: persist before sending more
}

// reportDue tells whether the scheduled report of kind is due at now: its
// send time (Monday or the 1st, 07:00) has passed less than a day ago and
// its period was not sent yet. It returns the period start to remember.
func reportDue(kind string, now time.Time, loc *time.Location, sent time.Time) (time.Time, bool) {
	from, to, _, _ := reportPeriod(kind, now, loc)
	at := to.Add(7 * time.Hour)
	return from, !now.Before(at) && now.Sub(at) < 24*time.Hour && sent.Before(from)
}

// RunReports sends the scheduled reports until ctx ends. Delivery failures
// are retried every 30 minutes within the day the report is due.
func RunReports(ctx context.Context, s *service.Service) {
	path := filepath.Join(s.DataDir(), "report-state.json")
	st := loadReportState(path)
	s.Alerts().SetReportStateHealthy(!st.loadBlocked)
	if st.loadBlocked {
		log.Print(reportStateUnavailable)
		return // never overwrite unknown receipts; repair and restart explicitly
	}
	retry := time.Time{}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		if now.Before(retry) {
			continue
		}
		if err := st.prepare(path, s.Alerts()); err != nil {
			s.Alerts().SetReportStateHealthy(false)
			log.Print("report delivery state not saved; automatic reports paused")
			retry = now.Add(30 * time.Minute)
			continue
		}
		s.Alerts().SetReportStateHealthy(true)
		set := s.Current().Alerts.Report
		for _, k := range []struct {
			kind string
			on   bool
		}{{"weekly", set.Weekly}, {"monthly", set.Monthly}} {
			from, due := reportDue(k.kind, now, time.Local, time.Time{})
			if !k.on || !due {
				continue
			}
			targets, err := s.Alerts().ReportTargets()
			if err != nil {
				log.Printf("report destinations invalid: %v", err)
				retry = now.Add(30 * time.Minute)
				continue
			}
			if !slices.ContainsFunc(targets, func(t alerts.ReportTarget) bool { return !st.accepted(k.kind, from, t) }) {
				continue // every destination has it
			}
			rep := buildReport(s, k.kind, now, time.Local)
			if _, err := sendScheduledReport(ctx, s.Alerts(), &st, path, rep); err != nil {
				log.Printf("%s report incomplete; see delivery status for details", k.kind)
				retry = now.Add(30 * time.Minute)
			}
		}
	}
}
