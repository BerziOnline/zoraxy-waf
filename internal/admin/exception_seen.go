package admin

import (
	"cmp"
	"net/http"
	"slices"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/learning"
	"zoraxy-waf-plugin/internal/service"
)

// What a new exception can be made from: the recorded requests a rule stopped,
// or would have stopped, one entry per host, method and path. It names no
// client, no User-Agent, no value and no query string.
const (
	maxSeenRequests = 500
	maxSeenChecks   = 64 // as many as one preview takes
)

type seenCheck struct {
	RuleID   int       `json:"rule_id"`
	Argument string    `json:"argument,omitempty"` // empty: the rule named no field
	Count    int       `json:"count"`
	Last     time.Time `json:"last"`
}

type seenRequest struct {
	Host        string         `json:"host"`
	RouteID     string         `json:"route_id,omitempty"` // when the host is an alias of it
	Method      string         `json:"method"`
	Path        string         `json:"path"`   // as recorded, never a pattern
	Action      string         `json:"action"` // of the newest request
	Mode        string         `json:"mode"`   // of the newest request
	Count       int            `json:"count"`
	Blocked     int            `json:"blocked"`
	Open        int            `json:"open"`                  // the current settings would still stop them
	Local       int            `json:"local"`                 // confirmed from your own network
	Unconfirmed int            `json:"unconfirmed,omitempty"` // say so, but the address is not confirmed
	Tests       int            `json:"tests,omitempty"`       // from a scanner or a security test
	Last        time.Time      `json:"last"`
	LastID      string         `json:"last_id"`
	Mixed       []string       `json:"mixed,omitempty"`  // several attack types in one field of one request
	Strong      *events.Strong `json:"strong,omitempty"` // several checks of one type in one field of one request
	Checks      []seenCheck    `json:"checks"`
	MoreChecks  int            `json:"more_checks,omitempty"`
}

type seenHost struct {
	Host     string `json:"host"`
	Requests int    `json:"requests"` // entries, not single requests
}

type seenAnswer struct {
	Since     *time.Time    `json:"since,omitempty"` // oldest stored event
	Built     time.Time     `json:"built"`
	Revision  uint64        `json:"revision"`
	Total     int           `json:"total"`
	Truncated bool          `json:"truncated"`
	Hosts     []seenHost    `json:"hosts"`
	Requests  []seenRequest `json:"requests"`
}

func seenRequests(v *decisionView) []seenRequest {
	type key struct{ host, method, path string }
	type check struct {
		rule     int
		argument string
	}
	out := []seenRequest{}
	index := map[key]int{}
	checks := []map[check]int{}
	for _, ev := range v.rows {
		if ev.Action != events.ActionBlocked && ev.Action != events.ActionWouldBlock {
			continue
		}
		parts := slices.DeleteFunc(events.Suggest(ev), func(p events.Suggestion) bool { return config.IsFieldLimitRule(p.RuleID) })
		if len(parts) == 0 {
			continue
		}
		k := key{ev.Host, ev.Method, ev.Path}
		i, ok := index[k]
		if !ok {
			i = len(out)
			index[k] = i
			out = append(out, seenRequest{Host: ev.Host, Method: ev.Method, Path: ev.Path, Checks: []seenCheck{}})
			checks = append(checks, map[check]int{})
		}
		r := &out[i]
		if r.Count == 0 || ev.Time.After(r.Last) {
			r.Last, r.LastID, r.Action, r.Mode, r.RouteID = ev.Time, ev.ID, ev.Action, ev.Mode, ""
			if ev.RouteID != ev.Host {
				r.RouteID = ev.RouteID
			}
		}
		r.Count++
		if ev.Action == events.ActionBlocked {
			r.Blocked++
		}
		if v.config == nil || !passesNow(*v.config, ev, v.built) {
			r.Open++
		}
		if learning.VerifiedLocalEvent(ev) {
			r.Local++
		} else if learning.IsLocal(ev.ClientIP) && !ev.ClientIPVerified {
			r.Unconfirmed++
		}
		if scannerEvent(ev) || v.probes[ev.ID] != nil {
			r.Tests++
		}
		// One request that looks like an attack is enough to say so.
		if r.Mixed == nil {
			r.Mixed = ev.MixedAttack()
		}
		if r.Strong == nil {
			r.Strong = ev.StrongAttack()
		}
		for _, p := range parts {
			c := check{p.RuleID, p.Argument}
			at, ok := checks[i][c]
			if !ok {
				at = len(r.Checks)
				checks[i][c] = at
				r.Checks = append(r.Checks, seenCheck{RuleID: p.RuleID, Argument: p.Argument})
			}
			x := &r.Checks[at]
			x.Count++
			if ev.Time.After(x.Last) {
				x.Last = ev.Time
			}
		}
	}
	for i := range out {
		r := &out[i]
		slices.SortFunc(r.Checks, func(a, b seenCheck) int {
			return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Argument, b.Argument))
		})
		if n := len(r.Checks) - maxSeenChecks; n > 0 {
			r.Checks, r.MoreChecks = r.Checks[:maxSeenChecks:maxSeenChecks], n
		}
	}
	slices.SortStableFunc(out, func(a, b seenRequest) int { return b.Last.Compare(a.Last) })
	return out
}

// seen answers for one host, or for all without one. The hosts always cover
// everything stored, so the choice of a host does not depend on the limit.
func (c *decisionCache) seen(store *events.Store, host string) seenAnswer {
	v := c.read(store)
	v.seenOnce.Do(func() { v.seen = seenRequests(v) })
	a := seenAnswer{Since: v.activity.Since, Built: v.built, Revision: v.revision, Hosts: []seenHost{}, Requests: []seenRequest{}}
	at := map[string]int{}
	for _, r := range v.seen {
		i, ok := at[r.Host]
		if !ok {
			i = len(a.Hosts) // newest first, like the requests
			at[r.Host] = i
			a.Hosts = append(a.Hosts, seenHost{Host: r.Host})
		}
		a.Hosts[i].Requests++
		if host != "" && r.Host != host {
			continue
		}
		a.Total++
		if len(a.Requests) < maxSeenRequests {
			a.Requests = append(a.Requests, r)
		}
	}
	a.Truncated = a.Total > len(a.Requests)
	return a
}

func registerSeen(mux *http.ServeMux, s *service.Service, cache *decisionCache) {
	mux.HandleFunc("/ui/api/exceptions/seen", func(w http.ResponseWriter, r *http.Request) {
		if method(w, r, "GET") {
			service.JSON(w, cache.seen(s.Events(), r.URL.Query().Get("host")))
		}
	})
}
