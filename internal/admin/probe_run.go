package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"zoraxy-waf-plugin/internal/events"
)

// probeRun is a security test or a scan: one client trips many different
// checks at different addresses of a host within a minute. No app does that,
// so none of its requests is a false alarm to allow, and all of them are one
// task. It changes no protection.
type probeRun struct {
	ID         string    `json:"id"` // its newest request
	Host       string    `json:"host"`
	Client     string    `json:"client"`
	ClientName string    `json:"client_name,omitempty"`
	Requests   int       `json:"requests"`
	Kinds      int       `json:"kinds"`             // different kinds of check
	Seconds    int       `json:"seconds"`           // from the first to the last request, at least 1
	Open       int       `json:"open,omitempty"`    // requests under To do
	OpenID     string    `json:"open_id,omitempty"` // the newest of those
	Runs       int       `json:"runs,omitempty"`    // tests of this device with such requests
	Last       time.Time `json:"last"`
	source     string    // the device and host, as stored with a decision
	openAt     time.Time // time of OpenID
	open       []*probeRun
}

const (
	probeWindow = time.Minute
	probeKinds  = 4
	probePlaces = 3
)

// probeRuns finds the runs among the stored requests, by request ID. Each
// request counts with one kind, that of its first detection rule: a single
// wild request is no test.
func probeRuns(rows []events.Event) map[string]*probeRun {
	type source struct {
		host, client string
		verified     bool
	}
	by := map[source][]events.Event{}
	for _, ev := range rows {
		if (ev.Action == events.ActionBlocked || ev.Action == events.ActionWouldBlock) && ev.ID != "" && ev.ClientIP != "" && !ev.Time.IsZero() && ev.Category() != "" {
			k := source{ev.Host, ev.ClientIP, ev.ClientIPVerified}
			by[k] = append(by[k], ev)
		}
	}
	out := map[string]*probeRun{}
	for k, list := range by {
		if len(list) < probeKinds {
			continue
		}
		slices.SortStableFunc(list, func(a, b events.Event) int { return a.Time.Compare(b.Time) })
		sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%s\x00%t", k.host, k.client, k.verified))
		id := "probe:" + hex.EncodeToString(sum[:8])
		kinds, places := map[string]int{}, map[string]int{}
		count := func(ev events.Event, d int) {
			for m, key := range map[*map[string]int]string{&kinds: ev.Category(), &places: ev.Method + " " + ev.Path} {
				if (*m)[key] += d; (*m)[key] == 0 {
					delete(*m, key)
				}
			}
		}
		from, start, end := 0, -1, -1
		finish := func() {
			if start < 0 {
				return
			}
			part, all := list[start:end+1], map[string]bool{}
			for _, ev := range part {
				all[ev.Category()] = true
			}
			last := part[len(part)-1]
			run := &probeRun{ID: last.ID, source: id, Host: k.host, Client: k.client, Requests: len(part), Kinds: len(all),
				Seconds: max(1, int((last.Time.Sub(part[0].Time)+time.Second-1)/time.Second)), Last: last.Time}
			for _, ev := range part {
				out[ev.ID] = run
			}
			start = -1
		}
		for i, ev := range list {
			count(ev, 1)
			for ; ev.Time.Sub(list[from].Time) > probeWindow; from++ {
				count(list[from], -1)
			}
			if len(kinds) < probeKinds || len(places) < probePlaces {
				continue
			}
			if start < 0 || from > end { // a new run, not the same one going on
				finish()
				start = from
			}
			end = i
		}
		finish()
	}
	return out
}
