// Package events records redacted security events in a bounded in-memory
// ring and an asynchronous, size-capped, rotating JSONL file.
//
// Events never contain query/body/cookie/credential values: the query keeps
// parameter names only, headers keep names only (plus User-Agent and
// Content-Type), and rule messages are scrubbed of request values.
package events

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/fieldscope"
	"zoraxy-waf-plugin/internal/limitstats"
	"zoraxy-waf-plugin/internal/pathscope"
)

const (
	ActionAllowed    = "allowed"
	ActionWouldBlock = "would_block"
	ActionBlocked    = "blocked"
	ActionError      = "error"
	ActionOversize   = "oversize"

	fileName = "events.jsonl"
	redacted = "[redacted]"
)

// What a partly inspected request left uninspected.
const (
	PartialFields = "fields" // the fields behind the field limit
	PartialBody   = "body"   // the rest of a JSON, form or XML body behind the inspected prefix
	PartialUpload = "upload" // the rest of any other body (file uploads)
)

type Event struct {
	Lane             string    `json:"lane,omitempty"`
	CorePassed       bool      `json:"core_passed,omitempty"`
	CoalescedCount   uint64    `json:"coalesced_count,omitempty"`
	BodyCut          bool      `json:"body_cut,omitempty"`
	UploadConfirmed  bool      `json:"upload_confirmed,omitempty"`
	timingMissing    bool      // old JSON lacks timing; zero measurements are not proof
	Severity         string    `json:"severity,omitempty"`
	WaitMS           float64   `json:"wait_ms"`
	InspectMS        float64   `json:"inspect_ms"`
	TimeoutMS        int       `json:"timeout_ms,omitempty"`
	Version          int       `json:"v"`
	ID               string    `json:"id"`
	Time             time.Time `json:"time"`
	RouteID          string    `json:"route_id,omitempty"`
	Host             string    `json:"host"`
	ClientIP         string    `json:"client_ip"`
	ClientIPClaimed  string    `json:"client_ip_claimed,omitempty"` // disagreement prevents treating the source as local
	ClientIPVerified bool      `json:"client_ip_verified,omitempty"`
	ClientIPChecked  bool      `json:"client_ip_checked,omitempty"` // set only after the current ingress IP correction
	Country          string    `json:"country,omitempty"`           // ISO code, attacks only (Zoraxy's GeoIP lookup)
	Method           string    `json:"method"`
	Path             string    `json:"path"`
	Query            string    `json:"query,omitempty"`
	UserAgent        string    `json:"user_agent,omitempty"`
	ContentType      string    `json:"content_type,omitempty"`
	HeaderNames      []string  `json:"header_names,omitempty"`
	Engine           string    `json:"engine"`
	RuleSet          string    `json:"rule_set,omitempty"`
	Revision         uint64    `json:"revision"`
	Mode             string    `json:"mode"`
	Paranoia         int       `json:"paranoia_level,omitempty"`
	Action           string    `json:"action"`
	Status           int       `json:"status,omitempty"`
	Coverage         string    `json:"coverage"`
	// Partial says what was not inspected when Coverage is "partial".
	Partial            string         `json:"partial,omitempty"`
	BodyBytes          int            `json:"body_bytes"`
	DurationMS         float64        `json:"duration_ms"`
	AnomalyScore       int            `json:"anomaly_score,omitempty"`
	RuleDetails        bool           `json:"rule_details"`
	Matches            []engine.Match `json:"matches,omitempty"`
	Exceptions         []string       `json:"exceptions,omitempty"`
	Error              string         `json:"error,omitempty"`
	FieldLimit         int            `json:"field_limit,omitempty"`
	FieldOverflow      string         `json:"field_overflow,omitempty"`
	InspectionLimit    string         `json:"inspection_limit,omitempty"` // fields, body, time, capacity, json_memory, json_depth, request_head
	LimitAction        string         `json:"limit_action,omitempty"`
	URLFieldLimit      int            `json:"url_field_limit,omitempty"`
	URLFieldOverflow   string         `json:"url_field_overflow,omitempty"`
	BodyLimitBytes     int            `json:"body_limit_bytes,omitempty"`
	OversizeAction     string         `json:"oversize_action,omitempty"`
	StructuredOversize string         `json:"structured_oversize,omitempty"`
	UploadOversize     string         `json:"upload_oversize,omitempty"`
	RejectOversize     bool           `json:"reject_oversize"`
	URLFields          int            `json:"url_fields"`
	BodyFields         int            `json:"body_fields"`
	ObservedBodyBytes  int            `json:"observed_body_bytes"`
	ContentClass       string         `json:"content_class,omitempty"`
	CountsIncomplete   bool           `json:"counts_incomplete,omitempty"`
	PathBudgetID       string         `json:"path_budget_id,omitempty"`
	// NotInspected: turned away or passed on without inspection (capacity,
	// client share, deadline); no attack in the rankings.
	NotInspected bool `json:"not_inspected,omitempty"`
}

// NewID returns a random 128-bit hex identifier.
func NewID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// FromRequest builds a redacted event skeleton for r.
func FromRequest(r *engine.Request, matches []engine.Match) Event {
	path, rawQuery, _ := strings.Cut(r.RawURI, "?")
	ev := Event{
		Version:  1,
		ID:       r.ID,
		Time:     time.Now().UTC(),
		RouteID:  clip(strings.ToLower(r.RouteID), 253),
		Host:     clip(config.CanonicalHost(r.Host), 253),
		ClientIP: clip(r.ClientIP, 64),
		Method:   clip(r.Method, 16),
		Path:     clip(path, 1024),
		Query:    redactQuery(rawQuery),
	}
	names := make([]string, 0, len(r.Header))
	for k, v := range r.Header {
		names = append(names, clip(k, 64))
		switch {
		case len(v) == 0:
		case strings.EqualFold(k, "User-Agent"):
			ev.UserAgent = clip(v[0], 256)
		case strings.EqualFold(k, "Content-Type"):
			ev.ContentType = clip(v[0], 128)
		}
	}
	sort.Strings(names)
	if len(names) > 64 {
		names = names[:64]
	}
	ev.HeaderNames = names
	if len(matches) == 0 {
		return ev // nothing to scrub
	}
	sc := newScrubber(r)
	for _, m := range matches {
		m.Message = clip(sc.scrub(m.Message), 512)
		ev.Matches = append(ev.Matches, m)
	}
	return ev
}

// redactQuery keeps parameter names and replaces every value.
func redactQuery(q string) string {
	if q == "" {
		return ""
	}
	parts := strings.Split(q, "&")
	if len(parts) > 64 {
		parts = parts[:64]
	}
	for i, p := range parts {
		// Decoded first: an encoded "=" (token%3Dsecret) is a value too.
		if dp, err := url.QueryUnescape(p); err == nil {
			p = dp
		}
		k, _, hasValue := strings.Cut(p, "=")
		switch {
		case hasValue:
			parts[i] = clip(engine.Printable(k), 64) + "=" + redacted
		case plainFlag(k):
			parts[i] = k // a bare flag such as ?debug
		default:
			parts[i] = redacted // a bare value such as ?<token>
		}
	}
	return clip(strings.Join(parts, "&"), 2048)
}

// plainFlag: a short bare query word (?debug, ?nocache), not a value
// someone sent; tokens are longer or carry dots.
func plainFlag(s string) bool {
	if s == "" || len(s) > 16 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// scrubber removes request-supplied values from free text such as rule
// messages, which may embed matched data via macros.
type scrubber struct{ values []string }

func newScrubber(r *engine.Request) scrubber {
	var vals []string
	addQuery := func(raw string) {
		for p := range strings.SplitSeq(raw, "&") {
			if len(vals) >= 4096 { // bounded work per event, whatever the body
				return
			}
			_, v, ok := strings.Cut(p, "=")
			if !ok {
				v = p // a bare value
			}
			if dv, err := url.QueryUnescape(v); err == nil && dv != v {
				vals = append(vals, dv)
			}
			vals = append(vals, v)
		}
	}
	if _, q, ok := strings.Cut(r.RawURI, "?"); ok {
		addQuery(q)
	}
	if len(r.Body) > 0 {
		addQuery(string(clipBytes(r.Body, 8*1024))) // CRS messages expand no body values (messages_test); other engines are covered for the start
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			vals = append(vals, v)
			if strings.EqualFold(k, "Cookie") {
				for _, c := range strings.Split(v, ";") {
					_, cv, _ := strings.Cut(c, "=")
					vals = append(vals, strings.TrimSpace(cv))
				}
			}
			if f := strings.Fields(v); len(f) == 2 {
				vals = append(vals, f[1]) // "Bearer <token>"
			}
		}
	}
	out := vals[:0]
	seen := map[string]bool{}
	for _, v := range vals {
		if len(v) >= 4 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	// Longest first so a value containing another is replaced whole.
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	if len(out) > 256 {
		out = out[:256]
	}
	return scrubber{values: out}
}

func clipBytes(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}

func (s scrubber) scrub(msg string) string {
	// A placeholder no value can contain, so a later, shorter value never
	// matches inside an earlier replacement ("[redacted]" contains "dact").
	const mark = "\x00"
	for _, v := range s.values {
		if strings.Contains(msg, v) {
			msg = strings.ReplaceAll(msg, v, mark)
		}
	}
	return strings.ReplaceAll(msg, mark, redacted)
}

type Filter struct {
	sizeOrFields bool // internal query for retained global-policy evidence
	// ID selects one event (a link from an alert).
	ID          string
	LimitKind   string
	Method      string
	PathPattern string
	RuleIDs     []int
	Host        string
	Action      string
	RuleID      int
	ClientIP    string
	Text        string
	Since       time.Time
	Until       time.Time
	// Before is an exclusive end: “until 10:00” ends before 10:00. It keeps a
	// period exact at any timestamp precision.
	Before time.Time
	Limit  int
	// Category and FirstRule select attacks the way the overview counts
	// them: by attack type and by first detection rule.
	Category  string
	FirstRule int
	// Attacks leaves out requests that only a limit stopped: blocked or
	// would-block, but no rule found anything (as the attack alert counts).
	Attacks bool
	// Meaning selects the blocked and recorded requests of one kind
	// (Event.Meaning), as the overview counts them. Others stay listed.
	Meaning string
}

// passed says whether the request went on to its service. A would-block
// event carries the status the WAF would have answered, so the action decides.
func passed(ev *Event) bool {
	// Error status is diagnostic (503 even for fail-open), not an HTTP outcome.
	if ev.Action == ActionError || ev.Coverage == "unknown" && (ev.InspectionLimit == "time" || ev.InspectionLimit == "capacity") {
		return ev.LimitAction == "fail_open"
	}
	switch ev.Action {
	case ActionBlocked:
		return false
	case ActionOversize:
		return ev.Status < 400 // 413 with "reject oversize"
	}
	return true
}

// LimitKind includes legacy oversize records that predate inspection_limit.
func (ev Event) LimitKind() string {
	if ev.InspectionLimit != "" {
		return ev.InspectionLimit
	}
	if ev.Action == ActionOversize {
		if ev.Partial == PartialFields {
			return "fields"
		}
		return "body"
	}
	return ""
}

// Matches shares the exact UI/export filter with read-only finding evidence.
func (f Filter) Matches(ev Event) bool { return f.match(&ev) }

func (f Filter) match(ev *Event) bool {
	if f.sizeOrFields {
		k := ev.LimitKind()
		if k != "body" && k != "fields" {
			return false
		}
	}
	if f.ID != "" && !strings.HasPrefix(ev.ID, f.ID) { // the full ID or its first characters, as listed
		return false
	}
	if f.Method != "" && ev.Method != f.Method {
		return false
	}
	if f.LimitKind != "" && ev.LimitKind() != f.LimitKind {
		return false
	}
	if f.PathPattern != "" {
		match := pathscope.Match(f.PathPattern, ev.Path)
		if f.LimitKind != "" {
			match = limitstats.Match(f.PathPattern, ev.Path)
		}
		if !match {
			return false
		}
	}
	if len(f.RuleIDs) > 0 && !slices.ContainsFunc(ev.Matches, func(m engine.Match) bool { return slices.Contains(f.RuleIDs, m.RuleID) }) {
		return false
	}
	if f.Host != "" && ev.Host != f.Host && ev.RouteID != f.Host {
		return false
	}
	// "error,partial": either. "partial" is no action: it matches the events
	// whose request reached its service partly inspected (the overview's
	// "Not fully inspected"); a request the WAF rejected left no gap.
	if f.Action != "" && !slices.ContainsFunc(strings.Split(f.Action, ","), func(a string) bool {
		return a == ev.Action || a == "too_large" && (ev.LimitKind() == "body" || ev.LimitKind() == "fields") || a == "limit" && ev.LimitKind() != "" || a == "partial" && ev.Coverage == "partial" && passed(ev)
	}) {
		return false
	}
	if f.ClientIP != "" && ev.ClientIP != f.ClientIP {
		return false
	}
	if !f.Since.IsZero() && ev.Time.Before(f.Since) {
		return false
	}
	if !f.Until.IsZero() && ev.Time.After(f.Until) {
		return false
	}
	if !f.Before.IsZero() && !ev.Time.Before(f.Before) {
		return false
	}
	if f.RuleID != 0 {
		found := false
		for _, m := range ev.Matches {
			if m.RuleID == f.RuleID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if f.Attacks && ev.LimitOnly() {
		return false
	}
	if f.Meaning != "" {
		if m := ev.Meaning(); m != "" && m != f.Meaning {
			return false
		}
	}
	if f.Category != "" && !ev.inCategory(f.Category) {
		return false
	}
	if f.FirstRule != 0 {
		if m, ok := ev.FirstRule(); !ok || m.RuleID != f.FirstRule {
			return false
		}
	}
	if f.Text != "" {
		t := strings.ToLower(f.Text)
		hay := strings.ToLower(ev.Path + " " + ev.Error + " " + ev.UserAgent)
		for _, m := range ev.Matches {
			hay += " " + strings.ToLower(m.Message)
		}
		if !strings.Contains(hay, t) {
			return false
		}
	}
	return true
}

type Stats struct {
	Written     uint64 `json:"written"`
	Dropped     uint64 `json:"dropped"`
	WriteErrors uint64 `json:"write_errors"`
	Buffered    int    `json:"buffered"`
}

// Store is safe for concurrent use. Add never blocks on disk I/O.
type Store struct {
	diskMu     sync.Mutex // serializes rotation with cached file reads
	files      map[string]*cachedFile
	queryCache *cachedQuery
	generation atomic.Uint64
	mu         sync.RWMutex
	ring       []Event
	next       int
	full       bool

	dir      string
	maxBytes int64
	maxFiles int
	queue    chan Event
	done     chan struct{}
	closed   atomic.Bool
	closeMu  sync.RWMutex // Add holds it shared: no send after the queue is closed

	written, dropped, writeErrors atomic.Uint64
}

// NewStore creates a store writing to dir/events.jsonl, rotating at
// maxBytes and keeping maxFiles rotated files.
func NewStore(dir string, ring, maxBytes, maxFiles int) *Store {
	return newStore(dir, ring, maxBytes, maxFiles, 1024, true)
}

func newStore(dir string, ring, maxBytes, maxFiles, queue int, start bool) *Store {
	s := &Store{
		ring:     make([]Event, ring),
		dir:      dir,
		maxBytes: int64(maxBytes),
		maxFiles: maxFiles,
		queue:    make(chan Event, queue),
		done:     make(chan struct{}),
	}
	if start {
		go s.writer()
	} else {
		close(s.done)
	}
	return s
}

func (s *Store) Add(ev Event) {
	if ev.UploadConfirmed && ev.ContentClass == "upload" && ev.Partial == PartialUpload && ev.LimitKind() == "body" && ev.LimitAction == "allowed_partial" || ev.chosenPartial() {
		ev.Severity = "log"
	}
	if ev.Version == 0 {
		ev.Version = 1
	}
	s.mu.Lock()
	s.ring[s.next] = ev
	s.next = (s.next + 1) % len(s.ring)
	if s.next == 0 {
		s.full = true
	}
	s.generation.Add(1)
	s.mu.Unlock()
	s.closeMu.RLock()
	defer s.closeMu.RUnlock()
	if s.closed.Load() {
		s.dropped.Add(1)
		return
	}
	select {
	case s.queue <- ev:
	default:
		s.dropped.Add(1)
	}
}

// ringList snapshots the unflushed/recent tail.
func (s *Store) ringList(f Filter) []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := s.next
	if s.full {
		n = len(s.ring)
	}
	out := []Event{}
	for i := 0; i < n; i++ {
		idx := (s.next - 1 - i + len(s.ring)) % len(s.ring)
		ev := &s.ring[idx]
		if f.match(ev) {
			out = append(out, *ev)
			if f.Limit > 0 && len(out) >= f.Limit {
				break
			}
		}
	}
	return out
}

func (s *Store) Get(id string) (Event, bool) {
	if id == "" {
		return Event{}, false
	}
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	// Search the recent tail first, without constructing or replacing a query.
	s.mu.RLock()
	n := s.next
	if s.full {
		n = len(s.ring)
	}
	for i := 0; i < n; i++ {
		ev := s.ring[(s.next-1-i+len(s.ring))%len(s.ring)]
		if ev.ID == id {
			s.mu.RUnlock()
			return ev, true
		}
	}
	s.mu.RUnlock()
	s.refreshFilesLocked()
	for i := 0; i <= s.maxFiles; i++ {
		if c := s.files[s.filePath(i)]; c != nil {
			for j := len(c.rows) - 1; j >= 0; j-- {
				if c.rows[j].ID == id {
					return c.rows[j], true
				}
			}
		}
	}
	return Event{}, false
}

// Export writes matching retained events and the unflushed tail as JSONL, newest first.
func (s *Store) Export(w io.Writer, f Filter) error {
	enc := json.NewEncoder(w)
	for _, ev := range s.List(f) {
		if err := enc.Encode(ev); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Stats() Stats {
	return Stats{Written: s.written.Load(), Dropped: s.dropped.Load(), WriteErrors: s.writeErrors.Load(), Buffered: len(s.queue)}
}

// Close flushes queued events and stops the writer.
func (s *Store) Close() {
	s.closeMu.Lock()
	if s.closed.Swap(true) {
		s.closeMu.Unlock()
		return
	}
	close(s.queue)
	s.closeMu.Unlock()
	<-s.done
}

func (s *Store) writer() {
	defer close(s.done)
	var f *os.File
	var size int64
	open := func() error {
		if err := os.MkdirAll(s.dir, 0o700); err != nil {
			return err
		}
		fh, err := os.OpenFile(filepath.Join(s.dir, fileName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		st, err := fh.Stat()
		if err != nil {
			fh.Close()
			return err
		}
		f, size = fh, st.Size()
		return nil
	}
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	write := func(ev Event) {
		line, err := json.Marshal(ev)
		if err != nil {
			s.writeErrors.Add(1)
			return
		}
		line = append(line, '\n')
		if int64(len(line)) > s.maxBytes {
			s.dropped.Add(1)
			return
		}
		// One transaction with List/Get: no partial append or renamed-away
		// file can enter the cache. Add itself never waits for disk I/O.
		s.diskMu.Lock()
		defer s.diskMu.Unlock()
		defer s.generation.Add(1) // publish only after the disk mutation
		if f == nil {
			if err := open(); err != nil {
				s.writeErrors.Add(1)
				s.dropped.Add(1)
				return
			}
		}
		if size+int64(len(line)) > s.maxBytes {
			f.Close()
			f = nil
			if err := s.rotateLocked(); err != nil {
				s.writeErrors.Add(1)
				s.dropped.Add(1)
				return
			}
			if err := open(); err != nil {
				s.writeErrors.Add(1)
				s.dropped.Add(1)
				return
			}
		}
		n, err := f.Write(line)
		size += int64(n)
		if err != nil || n != len(line) {
			if n > 0 {
				f.Write([]byte{'\n'})
			}
			f.Close()
			f = nil
			s.writeErrors.Add(1)
			s.dropped.Add(1)
			return
		}
		s.written.Add(1)
	}
	for ev := range s.queue {
		write(ev)
	}
}

func (s *Store) rotate() error {
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	defer s.generation.Add(1)
	return s.rotateLocked()
}

// rotateLocked requires diskMu, including across the following open/write.
func (s *Store) rotateLocked() error {
	base := filepath.Join(s.dir, fileName)
	os.Remove(fmt.Sprintf("%s.%d", base, s.maxFiles))
	for i := s.maxFiles - 1; i >= 1; i-- {
		if err := os.Rename(fmt.Sprintf("%s.%d", base, i), fmt.Sprintf("%s.%d", base, i+1)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(base, base+".1"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// Remove anything beyond the configured retention (e.g. after lowering it).
	for i := s.maxFiles + 1; i <= 20; i++ {
		os.Remove(fmt.Sprintf("%s.%d", base, i))
	}
	return nil
}

// Suggestion is the narrowest exception that would have prevented one
// detection rule from matching this request.
type Suggestion struct {
	Family      string `json:"family,omitempty"`
	ExactHost   bool   `json:"exact_host,omitempty"`
	PathSyntax  int    `json:"path_syntax,omitempty"`
	Description string `json:"description,omitempty"`
	WidenPath   string `json:"widen_path,omitempty"`
	WidenHost   string `json:"widen_host,omitempty"`
	WidenField  string `json:"widen_field,omitempty"`
	RuleID      int    `json:"rule_id"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Argument    string `json:"argument,omitempty"`
}

// nonDetection reports rule IDs that only evaluate scores/correlation and
// must never be suggested as exceptions.
func IsDetectionRule(id int) bool { return !nonDetection(id) }

func ScannerRules[T any](rules []T, id func(T) int) bool {
	found := false
	for _, rule := range rules {
		n := id(rule)
		if !IsDetectionRule(n) {
			continue
		}
		if n/1000 != 913 {
			return false
		}
		found = true
	}
	return found
}

func nonDetection(id int) bool {
	// 911xxx (method enforcement) is a detection: it is the reason a PUT or
	// PATCH is reported, and the learning findings and suggestions need it.
	return (id >= 900000 && id < 911000) || (id >= 949000 && id < 950000) || (id >= 959000 && id < 960000) || (id >= 980000 && id < 981000)
}

var argVars = map[string]bool{"ARGS": true, "ARGS_GET": true, "ARGS_POST": true, "ARGS_NAMES": true, "ARGS_GET_NAMES": true, "ARGS_POST_NAMES": true}

// DetectionParts also retains evidence on addresses that cannot safely be
// expressed as an exception. Learning must not lose those findings.
func DetectionParts(ev Event) []Suggestion { return detectionParts(ev, true) }

func detectionParts(ev Event, learning bool) []Suggestion {
	out := []Suggestion{}
	seen := map[struct {
		id  int
		arg string
	}]bool{}
	for _, m := range ev.Matches {
		if nonDetection(m.RuleID) {
			continue
		}
		add := func(arg string) {
			key := struct {
				id  int
				arg string
			}{m.RuleID, arg}
			if seen[key] {
				return
			}
			seen[key] = true
			out = append(out, Suggestion{RuleID: m.RuleID, Argument: arg, Host: ev.Host, Method: ev.Method, Path: ev.Path})
		}
		if len(m.Targets) == 0 {
			add("")
			continue
		}
		for _, target := range m.Targets {
			v, raw, _ := strings.Cut(target, ":")
			if !argVars[v] {
				add("")
				continue
			}
			if raw == "" {
				if learning {
					add("")
				}
				continue
			}
			arg, err := fieldscope.Normalize(raw)
			if err != nil {
				arg = raw
			} // unrepresentable fields never imply the whole request
			add(arg)
		}
	}
	return out
}

func Suggest(ev Event) []Suggestion {
	out := []Suggestion{}
	if !limitstats.ValidHost(ev.Host) || !limitstats.ValidMethod(ev.Method) || len(ev.Method) > 16 || !pathscope.Valid(ev.Path) || strings.Contains(ev.Path, "*") {
		return out
	}
	// WidenOptions offers a separate, evidence-backed opt-in.
	path := ev.Path
	for _, s := range detectionParts(ev, false) {
		if s.RuleID <= 0 || s.RuleID > 99999999 || len(s.Argument) > 256 || strings.ContainsAny(s.Argument, "\r\n") || strings.Contains(s.Argument, "*") && !fieldscope.Canonical(s.Argument) {
			continue
		}
		s.Path = path
		s.PathSyntax = 2
		s.ExactHost = true
		s.Description = FieldDescription(s.Argument)
		s.Family = Category(s.RuleID)
		if ev.RouteID != "" {
			s.WidenHost = ev.RouteID
		}
		out = append(out, s)
	}
	return out
}

// ReadStored calls fn for every event in the stored log files, oldest file
// first (events.jsonl.N … events.jsonl). Unreadable lines are skipped; it is
// used once to seed aggregates from what is already on disk.
func ReadStored(dir string, maxFiles int, fn func(Event)) {
	base := filepath.Join(dir, fileName)
	names := []string{}
	for i := maxFiles; i >= 1; i-- {
		names = append(names, fmt.Sprintf("%s.%d", base, i))
	}
	names = append(names, base)
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			var ev Event
			if json.Unmarshal(sc.Bytes(), &ev) == nil {
				fn(ev)
			}
		}
		f.Close()
	}
}
