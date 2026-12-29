package admin

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/fieldscope"
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/tally"
)

// A digest sorts every blocked or recorded request of a period by what it
// means for the admin: an attack from outside, a request from your own network
// (usually one of the admin's apps or a test), or a request that a size or
// time limit stopped although no attack was found in it. It is built from the
// stored events; Unsorted counts the requests the event log no longer holds.
type digest struct {
	Outside, Own, Limits amount
	Unsorted             uint64
	Sources              []tally.IPRow // attacks from outside by address, most first
	Ask                  []blockCase   // own network, blocked, and the current settings would block it again
	Allowed              []blockCase   // blocked, but the current settings let it pass
	Seen                 []blockCase   // own network, recorded only (learning or report only)
	Limited              []blockCase   // stopped by a limit, one line per host and limit
}

// amount: Passed of Count reached the app (host in learning or report only).
type amount struct{ Count, Passed uint64 }

func (a *amount) add(n uint64, passed bool) {
	a.Count += n
	if passed {
		a.Passed += n
	}
}

// blockCase is one kind of request: same host, address and reason, all
// clients together.
type blockCase struct {
	Host, Method, Path string // Path: IDs replaced by *; "" when the case covers several addresses
	What               string // attack type, or the limit in words
	Count              uint64
	Clients            []blockClient // most requests first
	Last               time.Time
}

type blockClient struct {
	IP, App string
	Count   uint64
}

func newDigest(list []events.Event, counted uint64, c config.Config, now time.Time, short bool) digest {
	var d digest
	var sorted uint64
	groups := map[*[]blockCase]map[string]int{}
	add := func(to *[]blockCase, ev events.Event, what string, address bool, n uint64) {
		b := blockCase{Host: ev.Host, Method: ev.Method, Path: learning.Pattern(ev.Path), What: what}
		key := b.Host + "\x00" + b.What
		if address {
			key += "\x00" + b.Method + "\x00" + b.Path
		}
		if groups[to] == nil {
			groups[to] = map[string]int{}
		}
		i, ok := groups[to][key]
		if !ok {
			i = len(*to)
			groups[to][key] = i
			*to = append(*to, b)
		}
		x := &(*to)[i]
		if x.Method != b.Method || x.Path != b.Path {
			x.Method, x.Path = "", "" // several addresses; stays empty, no request has an empty path
		}
		x.Count += n
		if ev.Time.After(x.Last) {
			x.Last = ev.Time
		}
		x.addClient(ev, n, short)
	}
	sources := map[string]*tally.IPRow{}
	for _, ev := range list {
		if ev.Action != events.ActionBlocked && ev.Action != events.ActionWouldBlock {
			continue
		}
		n, passed := max(1, ev.CoalescedCount), ev.Action == events.ActionWouldBlock
		sorted += n
		own, limit := learning.IsLocalEvent(ev), ev.LimitOnly()
		// Only a size limit can be answered by a setting; a broken connection
		// or a busy moment leaves nothing to decide.
		open := own && !passed && (!limit || ev.LimitKind() == "body" || ev.LimitKind() == "fields") && !passesNow(c, ev, now)
		switch {
		case limit:
			d.Limits.add(n, passed)
			switch {
			case open:
				add(&d.Ask, ev, limitWords(ev), true, n)
			case !passed && passesNow(c, ev, now):
				add(&d.Allowed, ev, limitWords(ev), true, n)
			default:
				what := limitWords(ev)
				if passed {
					what += " (let through)"
				}
				add(&d.Limited, ev, what, false, n)
			}
		case own:
			d.Own.add(n, passed)
			switch {
			case open:
				add(&d.Ask, ev, ev.Category(), true, n)
			case !passed: // the current settings let it pass
				add(&d.Allowed, ev, ev.Category(), true, n)
			default:
				add(&d.Seen, ev, ev.Category(), true, n)
			}
		default:
			d.Outside.add(n, passed)
			ip := ev.ClientIP
			if short {
				ip = shortIP(ip)
			}
			s := sources[ip]
			if s == nil {
				s = &tally.IPRow{IP: ip}
				sources[ip] = s
			}
			s.Count += n
			if s.Country == "" {
				s.Country = ev.Country
			}
			if !slices.Contains(s.Hosts, ev.Host) {
				s.Hosts = append(s.Hosts, ev.Host)
			}
			if k := ev.Category(); !slices.Contains(s.Categories, k) {
				s.Categories = append(s.Categories, k)
			}
		}
	}
	if counted > sorted {
		d.Unsorted = counted - sorted
	}
	for _, s := range sources {
		sort.Strings(s.Hosts)
		sort.Strings(s.Categories)
		d.Sources = append(d.Sources, *s)
	}
	sort.Slice(d.Sources, func(i, j int) bool {
		a, b := d.Sources[i], d.Sources[j]
		return a.Count > b.Count || a.Count == b.Count && a.IP < b.IP
	})
	for _, l := range []*[]blockCase{&d.Ask, &d.Allowed, &d.Seen, &d.Limited} {
		sort.SliceStable(*l, func(i, j int) bool {
			a, b := (*l)[i], (*l)[j]
			return a.Count > b.Count || a.Count == b.Count && a.Last.After(b.Last)
		})
		for _, x := range *l {
			sort.SliceStable(x.Clients, func(i, j int) bool { return x.Clients[i].Count > x.Clients[j].Count })
		}
	}
	return d
}

func (b *blockCase) addClient(ev events.Event, n uint64, short bool) {
	k := blockClient{IP: ev.ClientIP, App: alerts.AppLabel(ev.UserAgent)}
	if short {
		k.IP = shortIP(k.IP)
	}
	for i := range b.Clients {
		// A client that names no program is the same sender as one that does.
		if x := &b.Clients[i]; x.IP == k.IP && (x.App == k.App || x.App == "" || k.App == "") {
			x.Count += n
			x.App = cmp.Or(x.App, k.App)
			return
		}
	}
	k.Count = n
	b.Clients = append(b.Clients, k)
}

// limitWords names the limit that stopped a request, as a reader would.
func limitWords(ev events.Event) string {
	switch k := ev.LimitKind(); k {
	case "body":
		what := "request"
		if ev.ContentClass == "upload" {
			what = "upload"
		}
		if ev.BodyLimitBytes > 0 {
			return fmt.Sprintf("%s larger than %s KiB", what, num(uint64(ev.BodyLimitBytes/1024)))
		}
		return what + " too large"
	case "body_wait":
		return "connection broke off while sending"
	case "fields":
		limit := ev.FieldLimit
		if ev.URLFields > ev.URLFieldLimit && ev.URLFieldLimit > 0 {
			limit = ev.URLFieldLimit
		}
		if limit > 0 {
			return "more than " + num(uint64(limit)) + " fields"
		}
		return "too many fields"
	case "json_depth", "json_memory":
		return "JSON too complex to check"
	case "request_head":
		return "address or headers too long to check"
	case "missing_body":
		return "Zoraxy did not send the body"
	case "client_share":
		return "too many requests at once from one client"
	}
	return "no time to check it (WAF busy)"
}

// passesNow: with the current settings the WAF would no longer stop this
// recorded request. It compares recorded detections, not values, and says no
// when it cannot tell.
func passesNow(c config.Config, ev events.Event, now time.Time) bool {
	e := c.EffectiveRequest(ev.Host, ev.RouteID, ev.Method, ev.Path, now)
	lifted := func(rule int, target string) bool {
		return slices.ContainsFunc(c.Exceptions, func(x config.Exception) bool {
			return (x.RuleID == rule || x.AllRules && x.Argument != "") && x.Protocol == "" && c.InForce(x, now) && liftsTarget(x, ev, target)
		})
	}
	switch ev.LimitKind() {
	case "":
	case "body":
		policy, pass := e.StructuredOversize, false
		if ev.ContentClass == "upload" {
			policy = e.UploadOversize
		}
		if policy == "" || policy == config.OversizeLegacy {
			pass = !e.RejectOversize
		} else {
			pass = policy != config.OversizeReject
		}
		if !pass {
			return false
		}
	case "fields":
		// Like in the engine, an exception for the URL rule lifts both limits.
		if !lifted(config.FieldLimitRuleURL, "") {
			url := ev.URLFields <= e.URLMaxFields || e.URLFieldOverflow != config.URLFieldOverflowBlock
			body := ev.BodyFields <= e.MaxFields && !ev.CountsIncomplete || e.FieldOverflow == config.FieldOverflowPrefix || lifted(config.FieldLimitRuleBody, "")
			if !url || !body {
				return false
			}
		}
	default:
		return false
	}
	if ev.LimitOnly() {
		return true
	}
	found := false
	for _, m := range ev.Matches {
		if events.Category(m.RuleID) == "" || ev.LimitKind() == "fields" && config.IsFieldLimitRule(m.RuleID) {
			continue // scoring rules; the field limit was checked above
		}
		found = true
		if m.RuleID == config.MethodRuleID && e.AllowsMethod(ev.Method) {
			continue
		}
		targets := m.Targets
		if len(targets) == 0 {
			targets = []string{""}
		}
		if slices.ContainsFunc(targets, func(t string) bool { return !lifted(m.RuleID, t) }) {
			return false
		}
	}
	return found
}

// liftsTarget: exception x applies to the request and takes this target
// ("ARGS:name") out of its rule's check. The caller compares the rule.
func liftsTarget(x config.Exception, ev events.Event, target string) bool {
	if !x.MatchesScope(ev.Host, ev.RouteID, ev.Method, ev.Path) {
		return false
	}
	if x.Argument == "" {
		return true
	}
	switch v, arg, _ := strings.Cut(target, ":"); v {
	case "ARGS", "ARGS_NAMES", "ARGS_GET", "ARGS_GET_NAMES", "ARGS_POST", "ARGS_POST_NAMES":
		return fieldscope.Matches(x.Argument, arg)
	}
	return false
}
