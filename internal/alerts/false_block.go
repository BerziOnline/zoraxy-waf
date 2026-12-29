package alerts

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
)

// FalseBlock is one blocked request pattern that looks like a mistake, by
// the same rule as the Overview's "flagged requests": sent from the own
// network, or the same request from several clients over at least a day.
// All clients of the pattern are counted together. Never values from requests.
type FalseBlock struct {
	Key      string // stable id of the pattern (host, method, path pattern, detections)
	Host     string
	Method   string
	Path     string // path pattern, IDs replaced by *
	Rule     int    // first detection rule
	Category string // attack type of the rule
	Where    string // part of the request ("Field “message”", "the request")
	Count    int    // blocked requests of the pattern in the recent events
	// Local: all of them from your own network; LocalCount: how many were.
	// Without any, several clients sent it over at least a day.
	Local      bool
	LocalCount int
	Last       time.Time
	// Mixed: the attack types that hit one field together. Rare for an app,
	// so the message does not call the block a mistake.
	Mixed []string
	// Strong: how many checks of which type agreed on one field ("3 SQL
	// injection checks"); "" when it could be a mistake.
	Strong string
	// Scan: not one pattern but a whole security test or scan (Count requests).
	Scan *Scan
	// Sources: the client addresses with the most of these blocks (up to 3,
	// most first); DistinctSources counts all of them.
	Sources         []Top
	DistinctSources int
}

// Scan is a security test or scan: one client, many different checks.
type Scan struct {
	Kinds   int // different kinds of check
	Seconds int
	Event   string // its newest open request
}

// falseBlockMemory: how long a reported pattern that is no longer flagged is
// remembered, so a short gap in the list never announces old blocks again.
const falseBlockMemory = 7 * 24 * time.Hour

// falseBlockBundle: more new patterns than this in one minute come as one
// message (a new app or an update can trip many at once).
const falseBlockBundle = 3

// falseBlockState remembers what was reported. Blocks from before the alert
// was active (plugin start, alerts or the switch turned on) are already on
// the Overview and are never announced; a pattern alerts again only for
// blocks newer than its last message, and not before the cooldown. A pattern
// counts as reported only once its message is in the delivery queue, so a
// message the queue refuses (full, unreadable journal) is offered again.
type falseBlockState struct {
	active  bool
	from    time.Time
	seen    map[string]time.Time // pattern key → newest block already reported
	sent    map[string]time.Time // pattern key → when its last message was queued (alone or bundled)
	offered map[string]falseBlockOffer
}

// falseBlockOffer: the patterns one alert of this tick reports, and whether
// the queue already had a message under that alert key at that moment.
type falseBlockOffer struct {
	blocks  []FalseBlock
	prev    time.Time
	hadPrev bool
}

func (f *falseBlockState) apply(active bool, now time.Time) {
	if active && !f.active {
		f.from, f.seen, f.sent = now, map[string]time.Time{}, map[string]time.Time{}
	}
	f.active = active
}

// commitFalseBlocksLocked marks the patterns of every false-block alert the
// queue took in this tick as reported (caller holds mu, after queueing).
func (n *Notifier) commitFalseBlocksLocked(now time.Time) {
	st := &n.falseBlocks
	for key, o := range st.offered {
		last, ok := n.lastSent[key]
		if ok && last.Equal(now) && !(o.hadPrev && o.prev.Equal(now)) {
			for _, b := range o.blocks {
				st.seen[b.Key], st.sent[b.Key] = b.Last, now
			}
		}
	}
	st.offered = nil
}

// falseBlockAlertsLocked turns the current possible false blocks into
// alerts (caller holds mu). They count as reported only after the queue took
// them: commitFalseBlocksLocked.
func (n *Notifier) falseBlockAlertsLocked(now time.Time, list []FalseBlock, s Settings) []Alert {
	st := &n.falseBlocks
	st.offered = nil
	if !st.active {
		return nil
	}
	cooldown := time.Duration(s.CooldownMin) * time.Minute
	list = append([]FalseBlock(nil), list...)
	sort.SliceStable(list, func(i, j int) bool { return list[i].Count > list[j].Count })
	live := map[string]bool{}
	var fresh []FalseBlock
	for _, b := range list {
		if b.Key == "" {
			continue
		}
		live[b.Key] = true
		reported := st.from
		if t := st.seen[b.Key]; t.After(reported) {
			reported = t
		}
		last, sent := st.sent[b.Key]
		if b.Last.After(reported) && (!sent || now.Sub(last) >= cooldown) {
			fresh = append(fresh, b)
		}
	}
	// Forget patterns that left the list long ago (aged out of the recent
	// events), with their cooldown entry, so the maps stay bounded.
	for key, at := range st.sent {
		if !live[key] && now.Sub(at) > falseBlockMemory {
			delete(st.sent, key)
			delete(st.seen, key)
			delete(n.lastSent, falseBlockKey(key))
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	st.offered = map[string]falseBlockOffer{}
	offer := func(key string, blocks []FalseBlock) {
		prev, had := n.lastSent[key]
		st.offered[key] = falseBlockOffer{blocks: blocks, prev: prev, hadPrev: had}
	}
	if len(fresh) <= falseBlockBundle {
		out := make([]Alert, 0, len(fresh))
		for _, b := range fresh {
			offer(falseBlockKey(b.Key), []FalseBlock{b})
			out = append(out, n.withLink(falseBlockAlert(b), n.linkerLocked().falseBlockURL(b)))
		}
		return out
	}
	if last, ok := n.lastSent["false-blocks"]; ok && now.Sub(last) < cooldown {
		return nil // reported together after the cooldown
	}
	lines := make([]string, 0, falseBlockBundle)
	for _, b := range fresh[:falseBlockBundle] {
		if b.Scan != nil {
			lines = append(lines, fmt.Sprintf("a security test or scan on %s (%d requests)", b.Host, b.Count))
			continue
		}
		lines = append(lines, fmt.Sprintf("%s %s %s (rule %d, %d %s)", b.Host, b.Method, b.Path, b.Rule, b.Count, times(b.Count)))
	}
	offer("false-blocks", fresh)
	return []Alert{{Key: "false-blocks", Severity: "warning", Title: "Possible false blocks",
		Message: fmt.Sprintf("%d kinds of request were blocked that look like a mistake: %s; and %d more. They came from your own network or from several addresses over at least a day. "+
			"Nothing changes by itself: these requests stay blocked. Check them on the Overview under To do → flagged requests and allow the ones that are yours.",
			len(fresh), strings.Join(lines, "; "), len(fresh)-falseBlockBundle),
		Fields: map[string]string{"patterns": fmt.Sprint(len(fresh))}}}
}

// andList: "A and B", "A, B and C".
func andList(l []string) string {
	if len(l) < 2 {
		return strings.Join(l, "")
	}
	return strings.Join(l[:len(l)-1], ", ") + " and " + l[len(l)-1]
}

func falseBlockKey(pattern string) string { return "false-block:" + pattern }

func times(n int) string {
	if n == 1 {
		return "time"
	}
	return "times"
}

// scanAlert: one message for a whole security test or scan.
func scanAlert(b FalseBlock, sources string) Alert {
	title, next := "Security test or scan", "Keep them blocked on the Overview under To do; one click decides all of them."
	if b.Local {
		title += " from your own network"
		next = "If this was your own test, keep them blocked on the Overview under To do; one click decides all of them. If not, check the device that sent it."
	}
	seconds := "1 second"
	if b.Scan.Seconds != 1 {
		seconds = fmt.Sprintf("%d seconds", b.Scan.Seconds)
	}
	fields := map[string]string{"host": b.Host, "count": fmt.Sprint(b.Count), "kinds": fmt.Sprint(b.Scan.Kinds)}
	if !b.Last.IsZero() {
		fields["last_seen"] = b.Last.UTC().Format(time.RFC3339)
	}
	return Alert{Key: falseBlockKey(b.Key), Severity: "warning", Title: title, Fields: fields,
		Message: fmt.Sprintf("%s: %d requests of one device hit %d different kinds of check within %s. No app does that.%s Nothing changes by itself: what was blocked stays blocked. %s",
			b.Host, b.Count, b.Scan.Kinds, seconds, sources, next)}
}

func falseBlockAlert(b FalseBlock) Alert {
	where := b.Where
	if where == "" {
		where = "the request"
	}
	if r := []rune(where); unicode.IsUpper(r[0]) {
		r[0] = unicode.ToLower(r[0])
		where = string(r)
	}
	rule := fmt.Sprintf("rule %d", b.Rule)
	if b.Category != "" {
		rule += " (" + b.Category + ")"
	}
	origin, why := "several clients", "The same request came from several addresses over at least a day, which is typical for a normal app feature and rare for an attack."
	switch {
	case b.Local:
		origin, why = "own network", "The requests came from your own network, so they are most likely a user or an app of yours."
	case b.LocalCount > 0:
		origin, why = "own network and others", fmt.Sprintf("%d of them came from your own network, so they are most likely a user or an app of yours.", b.LocalCount)
	}
	sources := ""
	if t := tops(b.Sources, true); t != "" {
		if more := b.DistinctSources - len(b.Sources); more == 1 {
			t += " · 1 more IP"
		} else if more > 1 {
			t += fmt.Sprintf(" · %d more IPs", more)
		}
		sources = " Sources: " + t + "."
	}
	title, next := "Possible false block", "If they are yours, allow them on the Overview under To do → flagged requests; if not, nothing to do."
	if b.Scan != nil {
		return scanAlert(b, sources)
	}
	if len(b.Mixed) > 1 || b.Strong != "" {
		found := b.Strong + " hit the same field"
		if len(b.Mixed) > 1 {
			found = andList(b.Mixed) + " in the same field"
		}
		title, why = "Blocked attack pattern from several addresses", found+": real attacks look like this, normal apps rarely do."
		next = "Choose Keep blocking on the Overview under To do → flagged requests, unless you know this request (a test, or text with program code)."
		if b.Local || b.LocalCount > 0 {
			title = "Blocked attack pattern from your own network"
			next += " If you do not know it, check the device that sent it."
		}
	}
	msg := fmt.Sprintf("%s: %s %s was blocked %d %s by %s in %s. %s%s Nothing changes by itself: these requests stay blocked. %s",
		b.Host, b.Method, b.Path, b.Count, times(b.Count), rule, where, why, sources, next)
	fields := map[string]string{"host": b.Host, "method": b.Method, "path": b.Path, "rule": fmt.Sprint(b.Rule), "where": b.Where, "count": fmt.Sprint(b.Count), "origin": origin}
	if len(b.Sources) > 0 {
		list := make([]string, len(b.Sources))
		for i, x := range b.Sources {
			list[i] = fmt.Sprintf("%s (%d)", x.Key, x.Count)
		}
		fields["sources"] = strings.Join(list, ", ")
	}
	if !b.Last.IsZero() {
		fields["last_seen"] = b.Last.UTC().Format(time.RFC3339)
	}
	return Alert{Key: falseBlockKey(b.Key), Severity: "warning", Title: title, Message: msg, Fields: fields}
}
