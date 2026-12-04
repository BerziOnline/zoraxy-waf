// Package admission owns process-wide inspection slots and fair bounded queues.
package admission

import (
	"container/list"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

type Lane uint8

const (
	Light Lane = iota
	Heavy
)

func (l Lane) String() string {
	if l == Heavy {
		return "heavy"
	}
	return "light"
}

type Outcome string

const (
	Started      Outcome = "started"
	Overload     Outcome = "capacity"
	ClientShare  Outcome = "client_share"
	Deadline     Outcome = "time"
	Canceled     Outcome = "canceled"
	CorePassed   Outcome = "core_passed"
	CoreWindow   Outcome = "core_window"
	LightWaiting         = 256
	HeavyWaiting         = 16
	WaitingBytes         = 16 << 20
	reserve              = 25 * time.Millisecond
	CoreDeadline         = 3 * time.Second
	sampleLife           = 30 * time.Second
)

type Limits struct{ Total, Heavy int }
type State struct {
	Running, HeavyRunning, Waiting, Bytes, Clients int
	Limits                                         Limits
}

// Identity is never reconstructed from forwarding headers here. A disputed
// effective address alone is insufficient evidence to penalise a client.
type Identity struct{ Effective, Claimed string }

func ClientKey(s string) string {
	if s == "" {
		return ""
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	if ip.Is4In6() {
		return ip.Unmap().String()
	}
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return s
}
func identity(i Identity) Identity {
	i.Effective = ClientKey(i.Effective)
	i.Claimed = ClientKey(i.Claimed)
	return i
}
func (i Identity) claimKey() string {
	if i.Claimed != "" {
		return i.Claimed
	}
	return i.Effective
}

type routeID struct {
	host, method, path string
	lane               Lane
}
type Metadata struct {
	CoreUntil time.Time
	route     routeID
}

func NewMetadata(entry time.Time, host, method, path string) Metadata {
	return Metadata{entry.Add(CoreDeadline), routeKey(host, method, path)}
}

type timingKey struct{}
type timing struct {
	context.Context
	meta Metadata
}

func (t *timing) Value(k any) any {
	if _, ok := k.(timingKey); ok {
		return t
	}
	return t.Context.Value(k)
}
func WithTiming(ctx context.Context, entry time.Time, host, method, path string) context.Context {
	return &timing{ctx, NewMetadata(entry, host, method, path)}
}

// The production path returns a value lease: no per-request closure/Once heap
// allocations. Release is idempotent; a lease must not be copied after use.
type Lease struct {
	a        *Controller
	l        Lane
	id       Identity
	released bool // protected by a.mu
}

func (l *Lease) Release() {
	if l.a == nil {
		return
	}
	a := l.a
	a.mu.Lock()
	if l.released {
		a.mu.Unlock()
		return
	}
	l.released = true
	q := &a.lanes[l.l]
	q.running--
	a.running--
	q.countID(l.id, -1)
	a.dispatch(a.now())
	a.mu.Unlock()
}

type sample struct {
	at   time.Time
	cost time.Duration
}
type samples struct {
	v    [64]sample
	next int
}

func (s *samples) add(at time.Time, cost time.Duration) {
	s.v[s.next] = sample{at, cost}
	s.next = (s.next + 1) % len(s.v)
}
func (s *samples) quartile(now time.Time) (time.Duration, int) {
	var values [64]time.Duration
	n := 0
	for _, v := range s.v {
		if v.cost > 0 && now.Sub(v.at) < sampleLife {
			values[n] = v.cost
			n++
		}
	}
	if n == 0 {
		return 0, 0
	}
	slices.Sort(values[:n])
	return values[(n-1)/4], n
}

type entry struct {
	id             Identity
	bytes          int
	ready          chan struct{}
	outcome        Outcome
	deadline, core time.Time
	cost           time.Duration
}
type laneQueue struct {
	clients            [][]*entry
	last               Identity
	lastSet            bool
	count, running     int
	costs              samples
	effective, claimed map[string]int
}

func (q *laneQueue) countID(id Identity, delta int) {
	for _, x := range []struct {
		key string
		m   map[string]int
	}{{id.Effective, q.effective}, {id.claimKey(), q.claimed}} {
		if x.key == "" {
			continue
		}
		x.m[x.key] += delta
		if x.m[x.key] == 0 {
			delete(x.m, x.key)
		}
	}
}
func uniqueLargest(m map[string]int, key string) bool {
	n := m[key]
	if key == "" || n < 2 {
		return false
	}
	for k, v := range m {
		if k != key && v >= n {
			return false
		}
	}
	return true
}
func (q *laneQueue) dominates(id Identity) bool {
	return uniqueLargest(q.effective, id.Effective) && (id.Claimed == "" || uniqueLargest(q.claimed, id.Claimed))
}
func (q *laneQueue) failure(e *entry, fallback Outcome) Outcome {
	if fallback != Canceled && fallback != CorePassed && q.dominates(e.id) {
		return ClientShare
	}
	return fallback
}

type routeCost struct {
	key   routeID
	costs samples
}
type Controller struct {
	now            func() time.Time
	mu             sync.Mutex
	limits         Limits
	lanes          [2]laneQueue
	running, bytes int
	routes         map[routeID]*list.Element
	lru            list.List
}

func New(l Limits) *Controller { return NewWithClock(l, time.Now) }
func NewWithClock(l Limits, now func() time.Time) *Controller {
	if now == nil {
		now = time.Now
	}
	a := &Controller{now: now, routes: make(map[routeID]*list.Element)}
	for i := range a.lanes {
		a.lanes[i].effective = make(map[string]int)
		a.lanes[i].claimed = make(map[string]int)
	}
	a.Resize(l)
	return a
}
func (a *Controller) Resize(l Limits) {
	a.mu.Lock()
	defer a.mu.Unlock()
	l.Total = max(1, l.Total)
	l.Heavy = max(1, min(l.Heavy, l.Total))
	a.limits = l
	a.dispatch(a.now())
}
func (a *Controller) State() State {
	a.mu.Lock()
	defer a.mu.Unlock()
	return State{a.running, a.lanes[Heavy].running, a.lanes[0].count + a.lanes[1].count, a.bytes, len(a.lanes[0].effective) + len(a.lanes[1].effective), a.limits}
}
func noop() {}

// Admit is the compatibility/test adapter. Service uses Acquire directly so
// its single deferred release does not allocate a function closure.
func (a *Controller) Admit(ctx context.Context, l Lane, client string, bodyBytes int) (func(), Outcome) {
	meta := Metadata{}
	if t, ok := ctx.Value(timingKey{}).(*timing); ok {
		meta = t.meta
	}
	lease, o := a.Acquire(ctx, l, Identity{Effective: client}, bodyBytes, meta)
	if o != Started {
		return noop, o
	}
	return lease.Release, o
}
func (a *Controller) Acquire(ctx context.Context, l Lane, id Identity, bodyBytes int, meta Metadata) (Lease, Outcome) {
	if l > Heavy || bodyBytes < 0 {
		return Lease{}, Overload
	}
	id = identity(id)
	probe := entry{id: id, bytes: bodyBytes, core: meta.CoreUntil}
	now := a.now()
	if deadline, ok := ctx.Deadline(); ok {
		probe.deadline = now.Add(time.Until(deadline))
	}
	a.mu.Lock()
	q := &a.lanes[l]
	now = a.now()
	laneCost, n := q.costs.quartile(now)
	// During cold start fewer than five samples cannot justify predictive
	// rejection. Zero is the optimistic bound; actual deadlines still apply.
	if n < 5 {
		laneCost = 0
	}
	probe.cost = laneCost
	meta.route.lane = l
	if el := a.routes[meta.route]; el != nil {
		a.lru.MoveToFront(el)
		if cost, n := el.Value.(*routeCost).costs.quartile(now); n >= 5 {
			probe.cost = cost
		}
	}
	if ctx.Err() != nil {
		a.mu.Unlock()
		return Lease{}, Canceled
	}
	q.countID(id, 1)
	if o := canStart(&probe, now); o != Started {
		o = q.failure(&probe, o)
		q.countID(id, -1)
		a.mu.Unlock()
		return Lease{}, o
	}
	if q.count == 0 && a.running < a.limits.Total && (l != Heavy || q.running < a.limits.Heavy) {
		q.running++
		a.running++
		a.mu.Unlock()
		return Lease{a: a, l: l, id: id}, Started
	}
	e := new(entry)
	*e = probe
	e.ready = make(chan struct{})
	idx := -1
	for i, c := range q.clients {
		if c[0].id.Effective == id.Effective {
			idx = i
			break
		}
	}
	if idx < 0 {
		q.clients = append(q.clients, []*entry{e})
	} else {
		q.clients[idx] = append(q.clients[idx], e)
	}
	q.count++
	a.bytes += e.bytes
	a.dispatch(now)
	if e.outcome == "" {
		cap := LightWaiting
		if l == Heavy {
			cap = HeavyWaiting
		}
		if q.count > cap {
			var victim *entry
			largest := 0
			for _, c := range q.clients {
				// Scheduling groups only the effective address. Inside that group,
				// the newest entry may belong to a different claimed client (CDN).
				// Remove the newest entry of the dominating identity, not its neighbour.
				for j := len(c) - 1; j >= 0; j-- {
					candidate := c[j]
					if q.dominates(candidate.id) {
						if len(c) > largest {
							victim = candidate
							largest = len(c)
						}
						break
					}
				}
			}
			if victim != nil {
				a.remove(l, victim, ClientShare)
			} else {
				a.remove(l, e, q.failure(e, Overload))
			}
		}
		if e.outcome == "" && a.bytes > WaitingBytes {
			a.remove(l, e, q.failure(e, Overload))
		}
		if e.outcome == "" && !e.deadline.IsZero() {
			position := 0
			for ci, c := range q.clients {
				for depth, v := range c {
					if v == e {
						for j, other := range q.clients {
							position += min(len(other), depth)
							if j < ci && len(other) > depth {
								position++
							}
						}
					}
				}
			}
			slots := a.limits.Total
			if l == Heavy {
				slots = a.limits.Heavy
			}
			wait := time.Duration(position/slots) * laneCost
			if !now.Add(wait + e.cost + reserve).Before(e.deadline) {
				a.remove(l, e, q.failure(e, Deadline))
			}
		}
	}
	a.mu.Unlock()
	select {
	case <-e.ready:
	case <-ctx.Done():
		a.mu.Lock()
		if e.outcome == "" {
			o := Canceled
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				o = q.failure(e, Deadline)
			}
			a.remove(l, e, o)
		}
		a.mu.Unlock()
	}
	a.mu.Lock()
	o := e.outcome
	if o == Started && ctx.Err() != nil {
		o = Canceled
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			o = q.failure(e, Deadline)
		}
		q.running--
		a.running--
		q.countID(id, -1)
		a.dispatch(a.now())
	}
	a.mu.Unlock()
	if o != Started {
		return Lease{}, o
	}
	return Lease{a: a, l: l, id: id}, Started
}
func canStart(e *entry, now time.Time) Outcome {
	if !e.core.IsZero() {
		if !now.Before(e.core) {
			return CorePassed
		}
		if !now.Add(e.cost).Before(e.core) {
			return CoreWindow
		}
	}
	if !e.deadline.IsZero() && !now.Add(e.cost+reserve).Before(e.deadline) {
		return Deadline
	}
	return Started
}
func (a *Controller) remove(l Lane, e *entry, o Outcome) {
	q := &a.lanes[l]
	for i, c := range q.clients {
		for j, v := range c {
			if v == e {
				c = append(c[:j], c[j+1:]...)
				if len(c) == 0 {
					q.clients = append(q.clients[:i], q.clients[i+1:]...)
				} else {
					q.clients[i] = c
				}
				q.count--
				a.bytes -= e.bytes
				if o != Started {
					q.countID(e.id, -1)
				}
				e.outcome = o
				close(e.ready)
				return
			}
		}
	}
}
func (a *Controller) dispatch(now time.Time) {
	for _, l := range []Lane{Heavy, Light} {
		q := &a.lanes[l]
		for q.count > 0 && a.running < a.limits.Total && (l != Heavy || q.running < a.limits.Heavy) {
			idx := 0
			if len(q.clients) > 1 && q.lastSet && q.clients[0][0].id.Effective == q.last.Effective {
				idx = 1
			}
			e := q.clients[idx][0]
			o := canStart(e, now)
			if o != Started {
				o = q.failure(e, o)
			}
			a.remove(l, e, o)
			if o == Started {
				q.last = e.id
				q.lastSet = true
				q.running++
				a.running++
				for i, c := range q.clients {
					if c[0].id.Effective == e.id.Effective {
						q.clients = append(append(q.clients[:i], q.clients[i+1:]...), c)
						break
					}
				}
			}
		}
	}
}
func (a *Controller) Observe(l Lane, host, method, path string, cost time.Duration) {
	a.observeKey(l, routeKey(host, method, path), cost)
}
func (a *Controller) ObserveContext(ctx context.Context, l Lane, cost time.Duration) {
	if t, ok := ctx.Value(timingKey{}).(*timing); ok {
		a.observeKey(l, t.meta.route, cost)
	}
}
func (a *Controller) ObserveMetadata(meta Metadata, l Lane, cost time.Duration) {
	a.observeKey(l, meta.route, cost)
}
func (a *Controller) observeKey(l Lane, key routeID, cost time.Duration) {
	key.lane = l
	if cost <= 0 {
		return
	}
	cost = min(cost, 30*time.Second)
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lanes[l].costs.add(now, cost)
	if e := a.routes[key]; e != nil {
		e.Value.(*routeCost).costs.add(now, cost)
		a.lru.MoveToFront(e)
		return
	}
	key = routeID{host: strings.Clone(key.host), method: strings.Clone(key.method), path: strings.Clone(key.path), lane: l}
	v := &routeCost{key: key}
	v.costs.add(now, cost)
	a.routes[key] = a.lru.PushFront(v)
	if a.lru.Len() > 1000 {
		e := a.lru.Back()
		delete(a.routes, e.Value.(*routeCost).key)
		a.lru.Remove(e)
	}
}
func (a *Controller) RouteCount() int { a.mu.Lock(); defer a.mu.Unlock(); return len(a.routes) }
func routeKey(host, method, path string) routeID {
	if len(host) > 253 {
		host = host[:253]
	}
	if len(method) > 20 {
		method = method[:20]
	}
	return routeID{host: host, method: method, path: Shape(path)}
}

// Shape retains only a bounded path and replaces decimal, UUID and hex IDs.
func Shape(path string) string {
	path, _, _ = strings.Cut(path, "?")
	if len(path) > 1024 {
		path = path[:1024]
	}
	var b strings.Builder
	original := path
	offset := 0
	changed := false
	for path != "" {
		part, rest, slash := strings.Cut(path, "/")
		id := part != ""
		hex := len(part) >= 16
		for _, c := range part {
			if c < '0' || c > '9' {
				id = false
			}
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '-') {
				hex = false
			}
		}
		if id || hex {
			if !changed {
				changed = true
				b.Grow(len(original))
				b.WriteString(original[:offset])
			}
			b.WriteByte('*')
		} else if changed {
			b.WriteString(part)
		}
		offset += len(part)
		if slash {
			if changed {
				b.WriteByte('/')
			}
			offset++
		}
		path = rest
	}
	if !changed {
		return original
	}
	return b.String()
}
