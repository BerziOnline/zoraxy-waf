package service

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
)

type fakeGeo struct {
	calls atomic.Int32
	err   error
}

func (f *fakeGeo) Country(_ context.Context, ip string) (string, error) {
	f.calls.Add(1)
	if f.err != nil {
		return "", f.err
	}
	if ip == "203.0.113.7" {
		return "UA", nil
	}
	return "<b>", nil // not an ISO code
}

type found struct {
	ip, cc string
	n      uint64
}

// The request never waits: an unknown IP is queued once, the attacks that
// waited are handed over with the answer, later attacks get it at once.
func TestCountriesNeverBlockAndCountTheWaitingAttacks(t *testing.T) {
	var c countries
	now := time.Now()
	if c.of("203.0.113.7", now) != "" {
		t.Fatal("no source, no country")
	}
	f := &fakeGeo{}
	c.src, c.queue = f, make(chan string, 4)
	for i := 0; i < 3; i++ {
		if got := c.of("203.0.113.7", now); got != "" {
			t.Fatalf("the request must not wait for the answer, got %q", got)
		}
	}
	var got []found
	add := func(ip, cc string, _ time.Time, n uint64) { got = append(got, found{ip, cc, n}) }
	c.lookup(<-c.queue, add)
	if len(c.queue) != 0 || f.calls.Load() != 1 || len(got) != 1 || got[0] != (found{"203.0.113.7", "UA", 3}) {
		t.Fatalf("one lookup for three attacks, all three counted: calls %d, %+v", f.calls.Load(), got)
	}
	if c.of("203.0.113.7", now) != "UA" || c.cached("203.0.113.7") != "UA" {
		t.Fatal("known afterwards")
	}
	c.of("198.51.100.2", now)
	c.lookup(<-c.queue, add)
	if c.of("198.51.100.2", now) != "" || len(c.queue) != 0 || len(got) != 1 {
		t.Fatal("an invalid answer is stored as unknown and not asked again")
	}
	// An older Zoraxy without the lookup: three failures pause the lookups.
	c.src = &fakeGeo{err: errors.New("Zoraxy API answered 404")}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		c.of(ip, now)
		c.lookup(<-c.queue, add)
	}
	if c.of("192.0.2.4", now); len(c.queue) != 0 {
		t.Fatal("lookups must pause after 3 failures")
	}
	// A full cache starts over: memory stays bounded, new IPs still get a
	// country, an IP is asked once per round, not once per attack.
	c.pause, c.src = time.Time{}, f
	delete(c.known, "203.0.113.7")
	for i := 0; len(c.known) < maxCountryIPs; i++ {
		c.known[fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)] = ""
	}
	c.of("203.0.113.7", now)
	c.of("203.0.113.7", now)
	if len(c.known) != 0 || len(c.queue) != 1 {
		t.Fatalf("full cache: known=%d queued=%d", len(c.known), len(c.queue))
	}
	c.lookup(<-c.queue, add)
	if c.of("203.0.113.7", now) != "UA" || len(c.queue) != 0 {
		t.Fatal("known again after the new round")
	}
}

// A blocked attack carries the country into the rankings, and into the
// events once the answer is there.
func TestAttackEventGetsTheCountry(t *testing.T) {
	s := newSvc(t, Options{})
	s.SetCountrySource(&fakeGeo{})
	setMode(t, s, config.ModeBlock)
	p := payload("GET", "/search?q=1%27%20OR%201%3D1--", "")
	p.ClientIP = "203.0.113.7"
	postSniff(t, s, p)
	deadline := time.Now().Add(5 * time.Second)
	for s.geo.cached("203.0.113.7") == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	now := time.Now()
	per := s.tally.Period(now.Add(-time.Hour), now.Add(time.Hour), 10)
	if len(per.Countries) != 1 || per.Countries[0].Key != "UA" || per.Countries[0].Count != 1 {
		t.Fatalf("the first attack counts for its country: %+v", per.Countries)
	}
	postSniff(t, s, p)
	evs := s.Events().List(events.Filter{})
	if len(evs) != 2 || evs[0].Country != "UA" {
		t.Fatalf("event country: %+v", evs)
	}
}
