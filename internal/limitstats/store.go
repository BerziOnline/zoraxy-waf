package limitstats

import (
	"container/list"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	MaxPerHost = 200
	MaxTotal   = 5000
)

// Observation is metadata only, never field names, values, headers or bodies.
// Maxima are independent; ContentClass becomes "mixed" across content classes.
// Counts saturate at MaxCount; Samples saturates at the uint64 maximum.
type Observation struct {
	Host         string    `json:"host"`
	Method       string    `json:"method"`
	Path         string    `json:"path"`
	URLFields    int       `json:"url_fields"`
	BodyFields   int       `json:"body_fields"`
	BodyBytes    int       `json:"body_bytes"`
	ContentClass string    `json:"content_class"`
	Samples      uint64    `json:"samples"`
	LastSeen     time.Time `json:"last_seen"`
}

// Snapshot exposes the evidence window explicitly: this store is memory only,
// and a restart clears observations, samples and evictions. Evictions counts
// discarded keys, not requests. Observations is always a JSON array (not null).
type Snapshot struct {
	Since        time.Time     `json:"since"`
	Observations []Observation `json:"observations"`
	Evictions    uint64        `json:"evictions"`
}

type key struct{ host, method, path string }
type entry struct {
	observation   Observation
	global, local *list.Element
}

// Store is safe for concurrent callers. Recency is the serial order of valid
// Observe calls (not the supplied timestamp); Lookup/Snapshot never touch it.
// A new key first evicts the host's LRU at 200 keys, then the global LRU at
// 5000. Equal timestamps therefore still have a deterministic eviction order.
type Store struct {
	mu        sync.Mutex
	since     time.Time
	entries   map[key]*entry
	hosts     map[string]*list.List
	lru       list.List
	evictions uint64
}

func New() *Store {
	return &Store{since: time.Now().UTC(), entries: make(map[key]*entry), hosts: make(map[string]*list.List)}
}

func contentClass(s string) (string, bool) {
	if len(s) > MaxContentClassLength {
		return "", false
	}
	switch s {
	case "":
		return "unknown", true
	case "unknown", "json", "form", "urlencoded", "multipart", "xml", "text", "structured", "upload", "binary", "octet-stream", "mixed":
		return s, true
	default:
		return "", false
	}
}

// Observe returns the previous observation BEFORE adding this sample. Invalid
// names are ignored, returning (Observation{},false); counters are clamped.
// The caller must evaluate an outlier against the previous learned maximum
// before calling Observe; this method does not make an enforcement decision.
func (s *Store) Observe(host, method, path string, urlFields, bodyFields, bodyBytes int, class string, now time.Time) (previous Observation, existed bool) {
	if !ValidHost(host) || !ValidMethod(method) {
		return
	}
	p := Normalise(path)
	if p == "" {
		return
	}
	c, valid := contentClass(class)
	if !valid {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = make(map[key]*entry)
		s.hosts = make(map[string]*list.List)
		s.since = time.Now().UTC()
	}
	k := key{host, method, p}
	e, ok := s.entries[k]
	if ok {
		previous, existed = e.observation, true
		s.lru.MoveToFront(e.global)
		s.hosts[host].MoveToFront(e.local)
	} else {
		if local := s.hosts[host]; local != nil && local.Len() >= MaxPerHost {
			s.evict(local.Back().Value.(*entry))
		}
		if len(s.entries) >= MaxTotal {
			s.evict(s.lru.Back().Value.(*entry))
		}
		// Clone even short substrings to avoid retaining a large backing request.
		k = key{strings.Clone(host), strings.Clone(method), p}
		e = &entry{observation: Observation{Host: k.host, Method: k.method, Path: k.path, ContentClass: strings.Clone(c)}}
		if s.hosts[k.host] == nil {
			s.hosts[k.host] = list.New()
		}
		e.global = s.lru.PushFront(e)
		e.local = s.hosts[k.host].PushFront(e)
		s.entries[k] = e
	}
	o := &e.observation
	o.URLFields = max(o.URLFields, BoundedCount(urlFields))
	o.BodyFields = max(o.BodyFields, BoundedCount(bodyFields))
	o.BodyBytes = max(o.BodyBytes, BoundedCount(bodyBytes))
	if o.ContentClass != c {
		o.ContentClass = "mixed"
	}
	if o.Samples < ^uint64(0) {
		o.Samples++
	}
	if now.After(o.LastSeen) {
		o.LastSeen = now.UTC()
	}
	return
}

func (s *Store) evict(e *entry) {
	o := e.observation
	delete(s.entries, key{o.Host, o.Method, o.Path})
	s.lru.Remove(e.global)
	local := s.hosts[o.Host]
	local.Remove(e.local)
	if local.Len() == 0 {
		delete(s.hosts, o.Host)
	}
	if s.evictions < ^uint64(0) {
		s.evictions++
	}
}

// Lookup returns a copy and does not alter samples, timestamps or LRU recency.
// Both raw paths and Normalise output are accepted, with no query retained.
func (s *Store) Lookup(host, method, path string) (Observation, bool) {
	if !ValidHost(host) || !ValidMethod(method) {
		return Observation{}, false
	}
	p := Normalise(path)
	if p == "" {
		return Observation{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[key{host, method, p}]
	if !ok {
		return Observation{}, false
	}
	return e.observation, true
}

func (s *Store) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := Snapshot{Since: s.since, Observations: make([]Observation, 0, len(s.entries)), Evictions: s.evictions}
	for _, e := range s.entries {
		snap.Observations = append(snap.Observations, e.observation)
	}
	sort.Slice(snap.Observations, func(i, j int) bool {
		a, b := snap.Observations[i], snap.Observations[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		return a.Path < b.Path
	})
	return snap
}

// Proposal returns ceil(1.5*n), rounded upward to 100 and capped at 10000.
// Zero/negative observations yield zero (no evidence, not a proposed limit).
// Clamp before multiplication so even a machine-sized int cannot overflow.
func Proposal(n int) int {
	if n <= 0 {
		return 0
	}
	if n >= 6667 {
		return 10000
	}
	scaled := (3*n + 1) / 2
	return min(((scaled+99)/100)*100, 10000)
}
