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
	"net/url"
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
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/service"
	"zoraxy-waf-plugin/internal/tally"
)

// A report answers three questions for a closed period without opening the
// UI: did attacks get through, is anything to do, what changed. The verdict
// comes first, the requests behind it follow. It never contains values from
// requests (query, body, cookies).

//go:embed report.html
var reportFS embed.FS

var reportPage = template.Must(template.New("report.html").Funcs(template.FuncMap{"n": num, "est": estimate, "ips": ipCount, "seen": seen, "askHint": func() string { return askHint }, "cases": func(r report, list []blockCase, ask bool) caseTable { return caseTable{r, list, ask} }}).ParseFS(reportFS, "report.html"))

type report struct {
	Title            string
	Kind             string
	From, To         time.Time // [From, To)
	Generated        time.Time
	Fault            string // engine problem
	Hosts            string // what the hosts do now, e.g. "8 of 8 hosts block attacks"
	Uncovered        []string
	Todo             []ProtectionItem
	Notes            []ProtectionItem // informational, no action needed
	Counts           history.Counts
	Prev             *history.Counts // nil: no comparison (period before the counters started)
	Now              digest
	Before           *digest // nil: the event log does not hold all of the comparison period
	Partial          []reportLine
	Ranking          tally.Period // printable report only: attacks from outside
	Incomplete       bool         // rankings start after From (aggregates are newer)
	CountsIncomplete bool
	CountsSince      time.Time
	Changes          []reportLine

	name func(ip string) string // host name of an own-network address, "" when unknown
	link func(url.Values) string
}

// reportLine is one line about several hosts: "1–5 Jun · App profile
// applied: a.example, b.example 3. Note".
type reportLine struct {
	When, Text, Note string
	Hosts            []hostCount
}

type hostCount struct {
	Host  string
	Count string // "" when the line needs no number per host
}

// reportKinds are the periods a report can cover.
var reportKinds = map[string]string{"weekly": "Weekly report", "monthly": "Monthly report", "7d": "Last 7 days", "30d": "Last 30 days"}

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
	short := cfg.Alerts.Report.ShortIPs
	sum := summarize(s, now, loc, "7d")
	r := report{Kind: kind, From: from, To: to, Generated: now.In(loc), Counts: s.History().Window(from, to), Ranking: s.Tally().Period(from, to, 5), Uncovered: sum.Uncovered,
		name: s.Names().Name, link: s.Alerts().EventsURL}
	if short {
		r.name = nil // a host name would tell more than the shortened address
	}
	r.Title = reportKinds[kind] + ", " + dateRange(from, to) + r.lastDay().Format(" 2006")
	// Compare only with a period the counters covered completely.
	if since, err := time.Parse(time.RFC3339, sum.History.Since); hasPrev && err == nil && !since.After(prevFrom) && sum.History.StorageError == "" {
		c := s.History().Window(prevFrom, from)
		r.Prev = &c
		if d := newDigest(s.Events().List(events.Filter{Since: prevFrom, Before: from}), c.Flagged(), cfg, now, short); d.Unsorted == 0 {
			r.Before = &d
		}
	}
	list := s.Events().List(events.Filter{Since: from, Before: to})
	r.Now = newDigest(list, r.Counts.Flagged(), cfg, now, short)
	r.Incomplete = r.Ranking.Since.IsZero() || r.Ranking.Since.After(from)
	r.CountsSince, _ = time.Parse(time.RFC3339, sum.History.Since)
	r.CountsSince = r.CountsSince.In(loc)
	r.CountsIncomplete = sum.History.Since == "" || r.CountsSince.After(from) || sum.History.StorageError != ""
	if !sum.Health.Engine.OK {
		r.Fault = "Engine problem: " + sum.Health.Engine.Detail
	}
	r.Hosts = hostLine(sum.Learning, now, loc)
	r.Partial = partialLines(s.History().PartialWindow(from, to), r.Counts)
	// Info items need no action ("starts blocking within 7 days"): notes, not
	// to-dos. Hosts without the WAF and partly checked requests have their
	// own line in the report, for its own period.
	for _, it := range sum.Protection.Items {
		switch {
		case it.OK || it.ID == "coverage" || it.ID == "partial" || it.ID == "engine":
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
	for _, ev := range list {
		if ev.LimitKind() != "fields" || ev.ContentClass != "structured" {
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
	if open > 20 {
		r.Notes = append(r.Notes, ProtectionItem{ID: "field-budget-more", Label: fmt.Sprintf("%d more paths have an open field-budget suggestion; review their requests in WAF → Events.", open-20), Info: true})
	}
	if changes, err := s.Changes(0); err != nil {
		r.Notes = append(r.Notes, ProtectionItem{ID: "changes", Label: "The list of changes could not be read.", Info: true})
	} else {
		r.Changes = changeLines(slices.DeleteFunc(changes, func(e config.PublicHistoryEntry) bool { return e.Time.Before(from) || !e.Time.Before(to) }), loc)
	}
	// Every time in the report in the report's zone, like its period.
	r.Ranking.IPs = slices.Clone(r.Ranking.IPs)
	for i := range r.Ranking.IPs {
		r.Ranking.IPs[i].First, r.Ranking.IPs[i].Last = r.Ranking.IPs[i].First.In(loc), r.Ranking.IPs[i].Last.In(loc)
	}
	r.Ranking.Since = r.Ranking.Since.In(loc)
	if short {
		r.Ranking.IPs = mergeShortIPs(r.Ranking.IPs)
	}
	for _, l := range [][]blockCase{r.Now.Ask, r.Now.Allowed, r.Now.Seen, r.Now.Limited} {
		for i := range l {
			l[i].Last = l[i].Last.In(loc)
		}
	}
	return r
}

// resolveNames looks the own-network addresses of the period up before a
// report is built: names are read from a cache that a quiet night has emptied.
func resolveNames(ctx context.Context, s *service.Service, kind string, now time.Time, loc *time.Location) {
	from, to, _, _ := reportPeriod(kind, now, loc)
	seen := map[string]bool{}
	var ips []string
	for _, ev := range s.Events().List(events.Filter{Since: from, Before: to, Action: "blocked,would_block"}) {
		if learning.IsLocal(ev.ClientIP) && !seen[ev.ClientIP] && len(ips) < 100 {
			seen[ev.ClientIP] = true
			ips = append(ips, ev.ClientIP)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	s.Names().Resolve(ctx, ips)
}

func (r report) lastDay() time.Time { return r.To.AddDate(0, 0, -1) }

// dateRange writes [from, to) as days: "1–7 Jun", "28 May – 3 Jun".
func dateRange(from, to time.Time) string {
	last := to.AddDate(0, 0, -1)
	switch {
	case last.Before(from) || from.Format(time.DateOnly) == last.Format(time.DateOnly):
		return from.Format("2 Jan")
	case from.Year() == last.Year() && from.Month() == last.Month():
		return from.Format("2") + "–" + last.Format("2 Jan")
	}
	return from.Format("2 Jan") + " – " + last.Format("2 Jan")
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

// hostLine says what the hosts do now.
func hostLine(l service.LearningSummary, now time.Time, loc *time.Location) string {
	if l.Hosts == 0 {
		return "No host is inspected: no Zoraxy route with the WAF tag has had traffic yet"
	}
	out := fmt.Sprintf("%d of %d protected hosts block attacks", l.Blocking, l.Hosts)
	if l.Blocking == l.Hosts && l.Hosts > 1 {
		out = fmt.Sprintf("All %d protected hosts block attacks", l.Hosts)
	}
	if l.Learning > 0 {
		out += fmt.Sprintf(", %d still learning", l.Learning)
		if l.NextHost != "" && l.NextAt.After(now) {
			out += fmt.Sprintf(" (%s blocks from %s)", l.NextHost, l.NextAt.In(loc).Format("2 Jan 15:04"))
		}
	}
	if l.Report > 0 {
		out += fmt.Sprintf(", %d report only", l.Report)
	}
	if l.Off > 0 {
		out += fmt.Sprintf(", %d switched off", l.Off)
	}
	return out
}

// partialLines says which requests reached an app without a full check.
func partialLines(hosts []history.HostPartial, c history.Counts) []reportLine {
	var uploads, large, fields uint64
	names := func(n func(history.HostPartial) uint64, total *uint64) (out []hostCount) {
		list := slices.Clone(hosts)
		sort.SliceStable(list, func(i, j int) bool { return n(list[i]) > n(list[j]) })
		for _, h := range list {
			if v := n(h); v > 0 {
				*total += v
				if h.Host == "" {
					h.Host = "other hosts"
				}
				out = append(out, hostCount{h.Host, num(v)})
			}
		}
		return out
	}
	up := names(func(h history.HostPartial) uint64 { return h.Upload }, &uploads)
	lg := names(func(h history.HostPartial) uint64 { return h.Body }, &large)
	fl := names(func(h history.HostPartial) uint64 { return h.Fields }, &fields)
	var out []reportLine
	if c.Error > 0 {
		out = append(out, reportLine{Text: count(c.Error, "request") + " not checked at all", Note: "The WAF was busy or failed."})
	}
	if large > 0 {
		out = append(out, reportLine{Text: count(large, "large request") + ", only the start checked", Hosts: lg})
	}
	if fields > 0 {
		out = append(out, reportLine{Text: count(fields, "request") + " with very many fields, only the first ones checked", Hosts: fl})
	}
	if uploads > 0 {
		out = append(out, reportLine{Text: count(uploads, "file upload") + ", start of the file checked", Hosts: up, Note: "Normal for large files."})
	}
	if known := uploads + large + fields; c.Partial > known {
		out = append(out, reportLine{Text: count(c.Partial-known, "more request") + " checked only in part"})
	}
	return out
}

func count(n uint64, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return num(n) + " " + one + "s"
}

// changeLines sums the saved changes of a period up by what they mean; the
// single saves are in the change list of the UI. entries: newest first.
func changeLines(entries []config.PublicHistoryEntry, loc *time.Location) []reportLine {
	type line struct {
		reportLine
		first, last time.Time
		saves       int
	}
	var blocking, profiles, others []*line
	note := func(list *[]*line, t time.Time, text, host string) {
		i := slices.IndexFunc(*list, func(l *line) bool { return l.Text == text })
		if i < 0 {
			i = len(*list)
			*list = append(*list, &line{reportLine: reportLine{Text: text}, first: t})
		}
		l := (*list)[i]
		l.last = t
		l.saves++
		if host != "" && !slices.ContainsFunc(l.Hosts, func(h hostCount) bool { return h.Host == host }) {
			l.Hosts = append(l.Hosts, hostCount{Host: host})
		}
	}
	type exception struct{ ID, Host string }
	read := func(v string) (map[string]int, int, bool) {
		var list []exception
		if v == "[]" || v == "" {
			return nil, 0, true
		}
		if json.Unmarshal([]byte("["+v+"]"), &list) != nil {
			return nil, 0, false
		}
		by := map[string]int{}
		for _, x := range list {
			by[x.Host]++
		}
		return by, len(list), true
	}
	var before, after string
	var exceptions line
	for _, e := range slices.Backward(entries) { // oldest first
		t := e.Time.In(loc)
		for _, c := range e.Changes {
			if c.Field == "exceptions" {
				if exceptions.saves == 0 {
					before, exceptions.first = c.From, t
				}
				after, exceptions.last = c.To, t
				exceptions.saves++
			}
		}
		// The host follows the beginning of the plugin's own notes.
		learned, isLearned := strings.CutPrefix(e.Note, service.NoteLearned)
		profile, isProfile := strings.CutPrefix(e.Note, service.NoteProfile)
		switch {
		case isLearned:
			host, _, _ := strings.Cut(learned, " ")
			note(&blocking, t, "Learning finished, now blocking", host)
		case isProfile:
			note(&profiles, t, "App profile applied or updated", profile)
		case e.Note != "":
			note(&others, t, strings.TrimSuffix(e.Note, "."), "")
		default:
			for _, c := range e.Changes {
				if c.Field == "exceptions" {
					continue
				}
				if text, host := describeChange(c); text != "" {
					note(&others, t, text, host)
				}
			}
		}
	}
	var out []reportLine
	emit := func(l *line) {
		l.When = dateRange(l.first, l.last.AddDate(0, 0, 1))
		out = append(out, l.reportLine)
	}
	for _, l := range slices.Concat(blocking, profiles) {
		emit(l)
	}
	if exceptions.saves > 0 {
		exceptions.Text = "Exceptions edited"
		old, a, okA := read(before)
		cur, b, okB := read(after)
		if okA && okB && a != b {
			exceptions.Text = fmt.Sprintf("Exceptions: %d → %d", a, b)
		}
		if okA && okB {
			hosts := map[string]int{}
			for h, n := range cur {
				hosts[h] += n
			}
			for h, n := range old {
				hosts[h] -= n
			}
			for h, n := range hosts {
				if n != 0 {
					exceptions.Hosts = append(exceptions.Hosts, hostCount{h, fmt.Sprintf("%+d", n)})
				}
			}
			sort.Slice(exceptions.Hosts, func(i, j int) bool { return exceptions.Hosts[i].Host < exceptions.Hosts[j].Host })
		}
		emit(&exceptions)
	}
	for _, l := range others {
		if l.saves > max(1, len(l.Hosts)) {
			l.Text += fmt.Sprintf(" (%d×)", l.saves)
		}
		l.Text = capital(l.Text)
		emit(l)
	}
	return out
}

func capital(s string) string {
	if s == "" {
		return s
	}
	// A line that starts with a host name keeps it as it is.
	if first, _, _ := strings.Cut(s, " "); strings.Contains(first, ".") {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

var modeNames = map[string]string{"off": "off", "learn": "learn, then block", "report": "report only", "block": "block", "inherit": "default mode"}

// overflowNames: what happens to a request over a limit.
var overflowNames = map[string]string{"block_notify": "reject and report", "prefix_notify": "check the first fields and report", config.URLFieldOverflowBlock: "reject", config.OversizeReject: "reject", config.OversizePrefix: "let through, start checked", config.OversizeLegacy: "as before"}

// fieldLabel names the settings that exist globally and per host.
var fieldLabel = map[string]string{"mode": "mode", "methods": "allowed methods", "max_fields": "fields inspected per source", "max_body_kb": "body inspection limit", "body_timeout_ms": "inspection timeout", "paranoia_level": "paranoia level", "max_concurrent": "parallel inspections",
	"field_overflow": "extra form and app fields", "url_field_overflow": "extra URL fields", "structured_oversize": "large form and app data", "upload_oversize": "large uploads", "profiles": "app profile", "dismissed_profiles": "app profile hint"}
var fieldUnit = map[string]string{"max_body_kb": " KiB", "body_timeout_ms": " ms"}
var hostField = regexp.MustCompile(`^hosts\.(.+)\.([a-z_]+)$`)

// describeChange says what a configuration change means, like the change
// list in the admin UI; internal fields say nothing to a reader. host is set
// for a setting of one host.
func describeChange(c config.Change) (text, host string) {
	field, to := c.Field, strings.Trim(c.To, `"`)
	if m := hostField.FindStringSubmatch(field); m != nil && fieldLabel[m[2]] != "" {
		host, field = m[1], m[2]
	} else if h, ok := strings.CutPrefix(field, "hosts."); ok {
		if to == "" || to == "null" {
			return "own settings removed", h
		}
		return "own settings added", h
	}
	if field == "coraza.paranoia_level" {
		field = "paranoia_level"
	}
	switch f := field; {
	case f == "revision" || f == "schema_version" || f == "learning.activated_at" || f == "hosts" || f == "alerts":
		return "", ""
	case f == "methods" || f == "profiles" || f == "dismissed_profiles":
		return fieldLabel[f] + " changed", host
	case host != "" && (to == "" || to == "null" || to == "0"):
		return fieldLabel[f] + ": as globally set", host
	case f == "mode":
		if n, ok := modeNames[to]; ok {
			to = n
		}
		if host == "" {
			return "default mode: " + to, ""
		}
		return "mode: " + to, host
	case f == "learning.days":
		return "learning period: " + to + " days", ""
	case f == "gc_target":
		return "speed level: " + to, ""
	case f == "fail_closed":
		if to == "true" {
			return "failed inspections: reject (503)", ""
		}
		return "failed inspections: let through", ""
	case f == "invert_failure_hosts":
		return "failure handling per host changed", ""
	case f == "path_budgets":
		return "limits for single addresses changed", ""
	case f == "alerts.enabled":
		if to == "true" {
			return "alerts on", ""
		}
		return "alerts off", ""
	case f == "alerts.sinks":
		return "alert receivers changed", ""
	case strings.HasPrefix(f, "alerts.smtp"):
		return "mail server for alerts changed", ""
	case strings.HasPrefix(f, "alerts.report"):
		return "scheduled reports changed", ""
	case f == "expired_exceptions":
		if to == config.ExpiredKeep {
			return "expired exceptions: keep applying, marked for review", ""
		}
		return "expired exceptions: stop applying", ""
	case strings.HasPrefix(f, "alerts."):
		return "alert settings changed", ""
	case f == "url_field_overflow" && to == config.URLFieldOverflowPrefix:
		return fieldLabel[f] + ": check the first fields", host
	case overflowNames[to] != "" && fieldLabel[f] != "":
		return fieldLabel[f] + ": " + overflowNames[to], host
	case fieldLabel[f] != "":
		return fieldLabel[f] + ": " + to + fieldUnit[f], host
	}
	return "other settings changed", ""
}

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

// Verdict answers the two questions of a report in one line: did attacks get
// through, and is anything to do. State: ok, warn, fault or none (no all-clear
// possible). Only complete data give an all-clear.
func (r report) Verdict() (state, text string) {
	d, todo := r.Now, len(r.Todo)+len(r.Now.Ask)
	state = "ok"
	if r.CountsIncomplete || d.Unsorted > 0 {
		state = "none" // a part of the period is unknown: no assurance
	}
	switch {
	case r.Counts.Total()+d.Outside.Count+d.Own.Count+d.Limits.Count == 0:
		state, text = "none", "No requests recorded in this period."
	case d.Unsorted > 0:
		text = count(r.Counts.Flagged(), "suspicious request") + ", all blocked."
		if n := r.Counts.WouldBlock; n > 0 {
			state, text = "warn", fmt.Sprintf("%s, %s not blocked.", count(r.Counts.Flagged(), "suspicious request"), num(n))
		}
		text += fmt.Sprintf(" %s of them are older than the event log and not sorted.", num(d.Unsorted))
	case d.Outside.Count == 0:
		text = "No attacks from outside found" + r.scope() + "."
	case d.Outside.Passed == 0:
		text = count(d.Outside.Count, "attack") + " from outside" + r.scope() + ", all blocked."
	default:
		state, text = "warn", fmt.Sprintf("%s from outside%s, %s not blocked (host was learning or report only).", count(d.Outside.Count, "attack"), r.scope(), num(d.Outside.Passed))
	}
	switch {
	case todo == 1:
		state, text = "warn", text+" 1 thing to check."
	case todo > 1:
		state, text = "warn", text+fmt.Sprintf(" %d things to check.", todo)
	case state == "ok" && r.Fault == "":
		text += " Nothing to do."
	}
	if r.Fault != "" {
		state, text = "fault", r.Fault+". "+text
	}
	return state, text
}

func (r report) State() string    { s, _ := r.Verdict(); return s }
func (r report) Headline() string { _, t := r.Verdict(); return t }

// scope limits the verdict to what was counted.
func (r report) scope() string {
	switch {
	case !r.CountsIncomplete:
		return ""
	case r.CountsSince.After(r.From):
		return " since " + r.CountsSince.Format("2 Jan 15:04")
	}
	return " among the recorded requests"
}

// Gap says that the counters miss a part of the period.
func (r report) Gap() string {
	switch {
	case !r.CountsIncomplete:
		return ""
	case r.CountsSince.After(r.From):
		return "Recorded since " + r.CountsSince.Format("2 Jan 2006 15:04") + "; nothing is known about the time before."
	}
	return "Some request counters could not be saved: the numbers can be too low."
}

type reportRow struct{ Name, Now, Before string }

// Rows is the table: this period and, when known, the one before.
func (r report) Rows() []reportRow {
	cell := func(a amount) string {
		if a.Passed > 0 {
			return fmt.Sprintf("%s (%s not blocked)", num(a.Count), num(a.Passed))
		}
		return num(a.Count)
	}
	group := func(name string, of func(digest) amount) reportRow {
		row := reportRow{Name: name, Now: cell(of(r.Now)), Before: "–"}
		if r.Before != nil {
			row.Before = cell(of(*r.Before))
		}
		return row
	}
	rows := []reportRow{
		group("Attacks from outside", func(d digest) amount { return d.Outside }),
		group("Suspicious, from your own network", func(d digest) amount { return d.Own }),
		group("Over a size or time limit", func(d digest) amount { return d.Limits }),
	}
	if r.Now.Unsorted > 0 {
		rows = append(rows, reportRow{"Older than the event log, not sorted", num(r.Now.Unsorted), "–"})
	}
	var p history.Counts
	if r.Prev != nil {
		p = *r.Prev
	}
	rows = append(rows,
		reportRow{"Not fully checked", num(r.Counts.NotFullyInspected()), num(p.NotFullyInspected())},
		reportRow{"All requests", num(r.Counts.Total()), num(p.Total())})
	if r.Prev == nil {
		for i := range rows {
			rows[i].Before = ""
		}
	}
	return rows
}

// Column heads of the table.
func (r report) Period() string { return dateRange(r.From, r.To) }
func (r report) PeriodBefore() string {
	if r.Prev == nil {
		return ""
	}
	_, _, before, _ := reportPeriod(r.Kind, r.Generated, r.From.Location())
	return dateRange(before, r.From)
}

type caseTable struct {
	Report report
	Cases  []blockCase
	Ask    bool
}

// Section is one list of blocked or recorded requests under its heading.
type Section struct {
	Title, Hint string
	Cases       []blockCase
}

const askHint = "From your own network and still blocked. One of your apps or a test? Then allow the request in the WAF. Unknown? Then look at that device."

func (r report) Sections() []Section {
	return []Section{
		{"Blocked then, allowed now", "", r.Now.Allowed},
		{"Seen in your own network, not blocked", "", r.Now.Seen},
		{"Over a limit, no attack found", "Usually a slow connection or a large, normal request. Raise a limit only if an app does not work properly.", r.Now.Limited},
	}
}

// Name is the host name of an own-network address, "" when unknown.
func (r report) Name(ip string) string {
	if r.name == nil {
		return ""
	}
	return r.name(ip)
}

// Private: a sender counted as outside although its address is private. The
// client may have chosen that address, so it is no proof of your own network.
func (r report) Private(ip string) bool { return learning.IsLocal(ip) }

// Link opens the requests of one case in the plugin page, "" without an address.
func (r report) Link(b blockCase) string {
	if r.link == nil {
		return ""
	}
	q := url.Values{"host": {b.Host}, "method": {b.Method}, "path": {b.Path}, "action": {"blocked"}, "since": {r.From.UTC().Format(time.RFC3339)}, "until": {r.To.UTC().Format(time.RFC3339)}}
	return r.link(q)
}

const (
	chatCases = 5 // lines per list in a chat or mail report; the printable report shows all
	chatNames = 4 // hosts per line
)

var stateIcon = map[string]string{"ok": "✅", "warn": "⚠️", "fault": "🔴", "none": "ℹ️"}

// markdown is the report as receivers show it (Mattermost, Slack, mail): the
// verdict, what to do, the numbers, then the requests behind them. Receivers
// print the title themselves.
func (r report) markdown() string {
	var b strings.Builder
	state, verdict := r.Verdict()
	fmt.Fprintf(&b, "%s **%s**\n%s", stateIcon[state], verdict, r.Hosts)
	if n := len(r.Uncovered); n > 0 {
		b.WriteString(". Not protected: " + codes(r.Uncovered, chatNames))
	}
	b.WriteString("\n")
	if g := r.Gap(); g != "" {
		b.WriteString("_" + g + "_\n")
	}
	if len(r.Todo)+len(r.Now.Ask) > 0 {
		b.WriteString("\n**To check**\n")
		for _, x := range r.Now.Ask[:min(chatCases, len(r.Now.Ask))] {
			b.WriteString("- " + r.caseLine(x))
			if u := r.Link(x); u != "" {
				b.WriteString(" · [Show](" + u + ")")
			}
			b.WriteString("\n")
		}
		b.WriteString(more(len(r.Now.Ask)))
		if len(r.Now.Ask) > 0 {
			b.WriteString("\n_" + askHint + "_\n") // the blank line ends the list
			if len(r.Todo) > 0 {
				b.WriteString("\n")
			}
		}
		writeItems(&b, r.Todo)
	}

	head := "| Requests | " + r.Period() + " |"
	rule := "|---|---:|"
	if r.Prev != nil {
		head, rule = head+" "+r.PeriodBefore()+" |", rule+"---:|"
	}
	b.WriteString("\n" + head + "\n" + rule + "\n")
	for _, row := range r.Rows() {
		fmt.Fprintf(&b, "| %s | %s |", row.Name, row.Now)
		if r.Prev != nil {
			b.WriteString(" " + row.Before + " |")
		}
		b.WriteString("\n")
	}

	if n := len(r.Now.Sources); n > 0 {
		b.WriteString("\n**Attacks from outside, by sender**\n")
		for _, x := range r.Now.Sources[:min(chatCases, n)] {
			from := alerts.Code(x.IP)
			if x.Country != "" {
				from += " (" + x.Country + ")"
			} else if r.Private(x.IP) {
				from += " (private address, sender not certain)"
			}
			fmt.Fprintf(&b, "- %s× %s · %s on %s\n", num(x.Count), from, strings.Join(x.Categories[:min(3, len(x.Categories))], ", "), codes(x.Hosts, 3))
		}
		if n > chatCases {
			var rest uint64
			for _, x := range r.Now.Sources[chatCases:] {
				rest += x.Count
			}
			fmt.Fprintf(&b, "- %s× from %s\n", num(rest), plural(n-chatCases, "other address", "other addresses"))
		}
	}
	for _, sec := range r.Sections() {
		if len(sec.Cases) == 0 {
			continue
		}
		b.WriteString("\n**" + sec.Title + "**\n")
		for _, x := range sec.Cases[:min(chatCases, len(sec.Cases))] {
			b.WriteString("- " + r.caseLine(x) + "\n")
		}
		b.WriteString(more(len(sec.Cases)))
		if sec.Hint != "" {
			b.WriteString("\n_" + sec.Hint + "_\n")
		}
	}
	writeLines(&b, "Not fully checked", r.Partial)
	writeLines(&b, "Changes to the protection", r.Changes)
	if len(r.Notes) > 0 {
		b.WriteString("\n**Good to know**\n")
		writeItems(&b, r.Notes)
	}
	return b.String()
}

// caseLine: "**6× SQL injection** · host · POST /path · from sender using program · last 5 Jun 17:00".
func (r report) caseLine(x blockCase) string {
	address := "several addresses"
	if x.Path != "" {
		address = alerts.Code(x.Method + " " + x.Path)
	}
	return fmt.Sprintf("**%s× %s** · %s · %s · from %s · last %s", num(x.Count), x.What, alerts.Code(x.Host), address, r.senders(x.Clients), x.Last.Format("2 Jan 15:04"))
}

// senders names up to two clients: the host name in your own network, else the
// address, and the program, which tells the admin fastest whose it is.
func (r report) senders(list []blockClient) string {
	var out []string
	for _, c := range list[:min(2, len(list))] {
		who := c.IP
		if n := r.Name(c.IP); n != "" {
			who = n
		}
		s := alerts.Code(who)
		if c.App != "" {
			s += " using " + alerts.Code(c.App)
		}
		out = append(out, s)
	}
	text := strings.Join(out, ", ")
	if n := len(list) - 2; n > 0 {
		text += fmt.Sprintf(" and %d more", n)
	}
	return text
}

// codes lists up to n names as code (they can come from requests).
func codes(names []string, n int) string {
	out := make([]string, 0, n+1)
	for _, x := range names[:min(n, len(names))] {
		out = append(out, alerts.Code(x))
	}
	text := strings.Join(out, ", ")
	if len(names) > n {
		text += fmt.Sprintf(" and %d more", len(names)-n)
	}
	return text
}

func more(n int) string {
	if n <= chatCases {
		return ""
	}
	return fmt.Sprintf("- and %d more kinds of request\n", n-chatCases)
}

func writeItems(b *strings.Builder, items []ProtectionItem) {
	for i, t := range items {
		if i == chatCases {
			fmt.Fprintf(b, "- and %d more\n", len(items)-i)
			return
		}
		label := t.Label
		if t.ID == "field-budget" {
			label = alerts.Code(label) // host and path of a request
		}
		b.WriteString("- " + label)
		if t.Hint != "" {
			b.WriteString(" · " + t.Hint)
		}
		b.WriteString("\n")
	}
}

func writeLines(b *strings.Builder, title string, lines []reportLine) {
	if len(lines) == 0 {
		return
	}
	b.WriteString("\n**" + title + "**\n")
	for i, l := range lines {
		if i == 2*chatCases {
			fmt.Fprintf(b, "- and %d more\n", len(lines)-i)
			return
		}
		b.WriteString("- ")
		if l.When != "" {
			b.WriteString(l.When + " · ")
		}
		b.WriteString(l.Text)
		for j, h := range l.Hosts {
			if j == chatNames {
				fmt.Fprintf(b, " and %d more", len(l.Hosts)-j)
				break
			}
			b.WriteString([]string{": ", ", "}[min(j, 1)] + alerts.Code(h.Host))
			if h.Count != "" {
				b.WriteString(" " + h.Count)
			}
		}
		if l.Note != "" {
			b.WriteString(". " + l.Note)
		}
		b.WriteString("\n")
	}
}

// fields are the figures for JSON receivers. "attacks" stays every blocked or
// recorded request, as before; the three groups split it up.
func (r report) fields() map[string]string {
	c, d := r.Counts, r.Now
	state, _ := r.Verdict()
	return map[string]string{"from": r.From.UTC().Format(time.RFC3339), "to": r.To.UTC().Format(time.RFC3339), "attacks": fmt.Sprint(c.Flagged()), "blocked": fmt.Sprint(c.Blocked),
		"would_block": fmt.Sprint(c.WouldBlock), "not_fully_inspected": fmt.Sprint(c.NotFullyInspected()), "requests": fmt.Sprint(c.Total()), "todo": fmt.Sprint(len(r.Todo) + len(d.Ask)),
		"state": state, "from_outside": fmt.Sprint(d.Outside.Count), "own_network": fmt.Sprint(d.Own.Count), "over_limit": fmt.Sprint(d.Limits.Count), "unsorted": fmt.Sprint(d.Unsorted)}
}

func registerReports(mux *http.ServeMux, s *service.Service) {
	mux.HandleFunc("/ui/report", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		kind, now := r.URL.Query().Get("period"), time.Now()
		resolveNames(r.Context(), s, kind, now, time.Local)
		if err := reportPage.Execute(w, buildReport(s, kind, now, time.Local)); err != nil {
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
		now := time.Now()
		resolveNames(r.Context(), s, req.Period, now, time.Local)
		rep := buildReport(s, req.Period, now, time.Local)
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
			resolveNames(ctx, s, k.kind, now, time.Local)
			rep := buildReport(s, k.kind, now, time.Local)
			if _, err := sendScheduledReport(ctx, s.Alerts(), &st, path, rep); err != nil {
				log.Printf("%s report incomplete; see delivery status for details", k.kind)
				retry = now.Add(30 * time.Minute)
			}
		}
	}
}
