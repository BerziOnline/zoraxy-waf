package service

import (
	"context"
	"sync"
	"time"
)

// CountrySource answers the country of an IP; *zoraxy.Client implements it
// with Zoraxy's own GeoIP database.
type CountrySource interface {
	Country(ctx context.Context, ip string) (string, error)
}

// SetCountrySource connects the country lookup (nil: no countries) and
// starts its worker once.
func (s *Service) SetCountrySource(src CountrySource) {
	s.geo.mu.Lock()
	s.geo.src = src
	start := s.geo.queue == nil
	if start {
		s.geo.queue = make(chan string, 256)
	}
	s.geo.mu.Unlock()
	if start {
		select {
		case <-s.histDone: // closing: no new loop
		default:
			s.loop(func() { s.geo.run(s.histDone, s.tally.AddCountry) })
		}
	}
}

// countries looks up the country of attacking IPs, once per IP and day.
// Requests never wait for it: an unknown IP is queued and answered by one
// worker; its attacks counted meanwhile get the country in the rankings once
// the answer is there. Clean requests never ask. After three failures in a
// row lookups pause for an hour (an older Zoraxy without the lookup).
type countries struct {
	mu       sync.Mutex
	src      CountrySource
	day      string
	known    map[string]string             // ip → ISO code, "" = unknown
	pending  map[string]map[string]waiting // ip → day → attacks waiting for the answer
	failures int
	pause    time.Time
	queue    chan string
}

type waiting struct {
	at time.Time
	n  uint64
}

const maxCountryIPs = 10000

// of returns the country of ip when known and otherwise queues the lookup,
// counting the attack at as waiting for it.
func (c *countries) of(ip string, at time.Time) string {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.src == nil || c.queue == nil || ip == "" || now.Before(c.pause) {
		return ""
	}
	if day := now.Format(time.DateOnly); day != c.day || c.known == nil {
		c.day, c.known = day, map[string]string{}
	}
	if cc, ok := c.known[ip]; ok {
		return cc
	}
	day := at.Format(time.DateOnly)
	if w, ok := c.pending[ip]; ok {
		w[day] = waiting{at: at, n: w[day].n + 1}
		return ""
	}
	if len(c.known) >= maxCountryIPs {
		c.known = map[string]string{} // bounded: start over, an IP is asked again at most once per round
	}
	if len(c.pending) >= maxCountryIPs {
		return ""
	}
	select {
	case c.queue <- ip:
		if c.pending == nil {
			c.pending = map[string]map[string]waiting{}
		}
		c.pending[ip] = map[string]waiting{day: {at: at, n: 1}}
	default: // queue full: asked again with the next attack of this IP
	}
	return ""
}

// cached returns the country of ip if it is known, without asking.
func (c *countries) cached(ip string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.known[ip]
}

// run answers queued lookups until done closes; found adds the attacks that
// waited for an answer to the country rankings.
func (c *countries) run(done <-chan struct{}, found func(ip, country string, at time.Time, n uint64)) {
	for {
		select {
		case <-done:
			return
		case ip := <-c.queue:
			c.lookup(ip, found)
		}
	}
}

func (c *countries) lookup(ip string, found func(ip, country string, at time.Time, n uint64)) {
	c.mu.Lock()
	src := c.src
	c.mu.Unlock()
	cc, err := "", error(nil)
	if src != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		cc, err = src.Country(ctx, ip)
		cancel()
	}
	c.mu.Lock()
	w := c.pending[ip]
	delete(c.pending, ip)
	if err != nil {
		if c.failures++; c.failures >= 3 {
			c.failures, c.pause = 0, time.Now().Add(time.Hour)
		}
		c.mu.Unlock()
		return
	}
	c.failures = 0
	cc = isoCode(cc)
	if c.known != nil && len(c.known) < maxCountryIPs {
		c.known[ip] = cc
	}
	c.mu.Unlock()
	if cc != "" && found != nil {
		for _, x := range w {
			found(ip, cc, x.at, x.n)
		}
	}
}

// isoCode accepts an ISO 3166-1 alpha-2 code ("DE"), else "".
func isoCode(c string) string {
	if len(c) == 2 && c[0] >= 'A' && c[0] <= 'Z' && c[1] >= 'A' && c[1] <= 'Z' {
		return c
	}
	return ""
}
