// Package names looks up, for display only, the host names of addresses in
// your own network (reverse DNS) and the addresses of upstream names. Callers
// read a cache and never wait: a missing entry starts a lookup in the
// background, and the next read has it. Public addresses are never looked up:
// a reverse lookup of an attacker's address would tell its DNS server that it
// was looked up, and its answer is chosen by the attacker.
package names

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Resolver is the part of *net.Resolver the cache needs.
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

const (
	found     = time.Hour        // keep an answer this long
	missing   = 10 * time.Minute // retry an address without a name after this
	timeout   = 2 * time.Second  // one lookup
	parallel  = 4                // lookups at once; more wait for the next read
	maxCached = 4096             // entries per kind; when full, expired and then any entries go
)

type entry struct {
	value []string
	until time.Time
}

// Cache holds reverse names (address → name) and forward addresses
// (name → addresses). The zero value is not usable; use New.
type Cache struct {
	r       Resolver
	now     func() time.Time
	mu      sync.Mutex
	names   map[string]entry
	addrs   map[string]entry
	pending map[string]bool
	slots   chan struct{}
	wg      sync.WaitGroup
}

// New returns a cache over r (nil: the system resolver).
func New(r Resolver) *Cache {
	if r == nil {
		r = net.DefaultResolver
	}
	return &Cache{r: r, now: time.Now, names: map[string]entry{}, addrs: map[string]entry{}, pending: map[string]bool{}, slots: make(chan struct{}, parallel)}
}

// Local: an address in your own network (private, loopback, link-local,
// shared address space as used by VPNs such as Tailscale).
func Local(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// Name returns the host name of a local address, or "" when it has none
// or is not known yet (then a lookup starts).
func (c *Cache) Name(ip string) string {
	if c == nil || !Local(ip) {
		return ""
	}
	a, _ := netip.ParseAddr(ip)
	key := a.Unmap().String()
	if v, ok := c.read(c.names, "n:"+key, key); ok {
		if len(v) > 0 {
			return v[0]
		}
		return ""
	}
	return ""
}

// Addrs returns the addresses a host name resolves to, or nil when it does
// not resolve or is not known yet (then a lookup starts). An address
// literal is returned as it is.
func (c *Cache) Addrs(host string) []string {
	if c == nil {
		return nil
	}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return []string{a.Unmap().String()}
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !validName(host) {
		return nil
	}
	v, _ := c.read(c.addrs, "a:"+host, host)
	return v
}

// read returns a fresh cached value, or starts a lookup.
func (c *Cache) read(m map[string]entry, pendingKey, key string) ([]string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if e, ok := m[key]; ok && now.Before(e.until) {
		return e.value, true
	}
	if c.pending[pendingKey] {
		return nil, false
	}
	select {
	case c.slots <- struct{}{}:
	default:
		return nil, false // all lookups busy: the next read tries again
	}
	c.pending[pendingKey] = true
	c.wg.Add(1)
	go c.lookup(m, pendingKey, key)
	return nil, false
}

func (c *Cache) lookup(m map[string]entry, pendingKey, key string) {
	defer c.wg.Done()
	defer func() { <-c.slots }()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var out []string
	if strings.HasPrefix(pendingKey, "n:") {
		list, err := c.r.LookupAddr(ctx, key)
		if err == nil {
			for _, n := range list {
				if n = strings.ToLower(strings.TrimSuffix(n, ".")); validName(n) {
					out = append(out, n)
					break // the first name is the one shown
				}
			}
		}
	} else {
		list, err := c.r.LookupHost(ctx, key)
		if err == nil {
			seen := map[string]bool{}
			for _, s := range list {
				if a, err := netip.ParseAddr(s); err == nil && !seen[a.Unmap().String()] {
					seen[a.Unmap().String()] = true
					out = append(out, a.Unmap().String())
				}
			}
		}
	}
	keep := missing
	if len(out) > 0 {
		keep = found
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.pending, pendingKey)
	now := c.now()
	if len(m) >= maxCached {
		// Full: drop expired entries first, then any until a quarter is free.
		for k, e := range m {
			if !now.Before(e.until) {
				delete(m, k)
			}
		}
		for k := range m {
			if len(m) < maxCached*3/4 {
				break
			}
			delete(m, k)
		}
	}
	m[key] = entry{value: out, until: now.Add(keep)}
}

// Resolve waits until the names of the local addresses in ips are known or
// ctx ends, for a report that nobody watches while it is built.
func (c *Cache) Resolve(ctx context.Context, ips []string) {
	if c == nil {
		return
	}
	for {
		open := false
		for _, ip := range ips {
			if a, err := netip.ParseAddr(ip); err == nil && Local(ip) {
				key := a.Unmap().String()
				_, known := c.read(c.names, "n:"+key, key)
				open = open || !known
			}
		}
		if !open {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Wait blocks until the running lookups are done (tests).
func (c *Cache) Wait() { c.wg.Wait() }

// validName: a DNS name as shown to the admin (letters, digits, '-', '.',
// '_'), at most 253 characters. Anything else from a DNS answer is dropped.
func validName(s string) bool {
	if s == "" || len(s) > 253 || strings.HasPrefix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return false
		}
	}
	return true
}
