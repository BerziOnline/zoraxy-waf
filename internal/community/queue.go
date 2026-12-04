package community

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

const MaxQueueEntries = 128
const maxQueueBytes = 512 * 1024
const maxAttempts = 8

var ErrDisabled = errors.New("community sharing is disabled")
var ErrFull = errors.New("community queue is full")
var ErrBusy = errors.New("community delivery already in progress")

type QueueEntry struct {
	ExceptionID  string        `json:"exception_id,omitempty"`
	Revision     string        `json:"exception_revision,omitempty"`
	Reason       string        `json:"reason,omitempty"`
	Failure      string        `json:"failure,omitempty"`
	Excluded     bool          `json:"excluded,omitempty"`
	Choice       *ShieldChoice `json:"choice,omitempty"`
	Body         string        `json:"body,omitempty"`
	DisplayState string        `json:"display_state,omitempty"`
	Schedule     string        `json:"schedule,omitempty"`
	Services     []string      `json:"services,omitempty"`
	LastSent     string        `json:"last_sent,omitempty"`
	Fingerprint  string        `json:"fingerprint"`
	Proposal     Proposal      `json:"proposal"`
	State        string        `json:"state"`
	Attempts     int           `json:"attempts"`
	Created      int64         `json:"created"`
	Next         int64         `json:"next"`
}
type queueState struct {
	Schema     string       `json:"schema"`
	Endpoint   string       `json:"endpoint"`
	Enabled    bool         `json:"enabled"`
	PauseUntil int64        `json:"pause_until"`
	Entries    []QueueEntry `json:"entries"`
}
type Queue struct {
	mu       sync.Mutex
	store    *diskStore
	state    queueState
	shield   *shieldStore
	endpoint string
	client   *http.Client
	sending  bool
	cancel   context.CancelFunc
	closed   bool
	now      func() time.Time
}

// OpenQueue is only the bounded transport spool. StartShield opens the separate
// per-exception ledger and migrates the configured installation once.
func OpenQueue(path, endpoint string) (*Queue, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/v1/proposals" {
		return nil, errors.New("invalid community endpoint")
	}
	store, err := openStore(path)
	if err != nil {
		return nil, err
	}
	q := &Queue{store: store, endpoint: endpoint, now: time.Now, client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, state: queueState{Schema: "waf-profile-queue/v1", Endpoint: endpoint, Entries: []QueueEntry{}}}
	b, err := store.read(maxQueueBytes)
	if err == nil && b != nil {
		q.state = queueState{}
		err = strictJSON(b, &q.state, maxQueueBytes)
		if err == nil {
			err = q.validateState()
		}
		if normalized, e := canonical(q.state); e != nil || !bytes.Equal(normalized, b) {
			err = ErrStore
		}
	}
	if err != nil {
		store.close()
		return nil, ErrStore
	}
	return q, nil
}
func (q *Queue) validateState() error {
	if q.state.Schema != "waf-profile-queue/v1" || q.state.Endpoint != q.endpoint || q.state.Entries == nil || len(q.state.Entries) > MaxQueueEntries || q.state.PauseUntil < 0 {
		return ErrStore
	}
	seen := map[string]bool{}
	for _, e := range q.state.Entries {
		_, id, err := Preview(e.Proposal)
		if err != nil || e.Fingerprint != id || seen[id] || e.Attempts < 0 || e.Attempts > maxAttempts || e.Created <= 0 || e.Next < 0 || (e.State != "pending" && e.State != "sent" && e.State != "failed") {
			return ErrStore
		}
		seen[id] = true
	}
	return nil
}

// q.mu held. A storage failure must never restore a previously enabled sender.
func (q *Queue) failClosed() {
	q.state.Enabled = false
	if q.shield != nil {
		q.shield.state.Enabled = false
	}
	if q.cancel != nil {
		q.cancel()
	}
}
func (q *Queue) persist() error {
	if err := q.store.write(q.state, maxQueueBytes); err != nil {
		q.failClosed()
		return err
	}
	return nil
}

// q.mu held. If either half fails, persist OFF to both stores independently.
// Returning the original error remains mandatory even if the OFF writes recover.
func (q *Queue) persistBoth(spool, ledger func() error) error {
	err := errors.Join(spool(), ledger())
	if err == nil {
		return nil
	}
	q.failClosed()
	return errors.Join(err, spool(), ledger())
}

// OFF cancels current I/O but never deletes exceptions, choices or queued work.
// Bytes already accepted by the receiver cannot be recalled.
func (q *Queue) SetOptIn(enabled bool) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return ErrStore
	}
	resume := enabled && !q.state.Enabled
	q.state.Enabled = enabled
	if !enabled && q.cancel != nil {
		q.cancel()
	}
	if q.shield != nil {
		if resume {
			// The global floor also protects against a cancelled old send finishing
			// after re-enable and overwriting an entry's retry timestamp.
			q.shield.state.NotBefore = max(q.shield.state.NotBefore, firstShieldNight(q.now()).Unix())
			for i := range q.shield.state.Entries {
				e := &q.shield.state.Entries[i]
				if e.State == "pending" {
					e.Next = max(e.Next, q.schedule(time.Unix(q.shield.state.NotBefore, 0).In(q.now().Location())))
				}
			}
		}
		q.shield.state.Enabled = enabled
		return q.persistBoth(q.persist, q.persistShield)
	}
	return q.persist()
}
func (q *Queue) Enabled() bool { q.mu.Lock(); defer q.mu.Unlock(); return !q.closed && q.state.Enabled }
func (q *Queue) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return nil
	}
	q.closed = true
	if q.cancel != nil {
		q.cancel()
	}
	// Keep the lifetime locks until the outstanding response is recorded.
	// Close is nonblocking; SendOne owns the final store close while sending.
	if q.sending {
		return nil
	}
	return q.closeStores()
}
func (q *Queue) closeStores() error {
	var err error
	if q.shield != nil {
		err = q.shield.store.close()
	}
	return errors.Join(err, q.store.close())
}
func (q *Queue) Entries() []QueueEntry {
	q.mu.Lock()
	defer q.mu.Unlock()
	return cloneEntries(q.state.Entries)
}
func cloneEntries(entries []QueueEntry) []QueueEntry {
	b, _ := json.Marshal(entries)
	var out []QueueEntry
	_ = json.Unmarshal(b, &out)
	return out
}

// SendOne reserves both budgets before I/O. Shield re-derives one current item
// into the spool, never relying on spool capacity for backlog persistence.
func (q *Queue) SendOne(ctx context.Context) (bool, error) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return false, ErrStore
	}
	if !q.state.Enabled {
		q.mu.Unlock()
		return false, ErrDisabled
	}
	if q.sending {
		q.mu.Unlock()
		return false, ErrBusy
	}
	now := q.now().Unix()
	if q.shield != nil {
		ready, err := q.prepareShield()
		if err != nil || !ready {
			q.mu.Unlock()
			return false, err
		}
	}
	if q.state.PauseUntil > now {
		q.mu.Unlock()
		return false, nil
	}
	index := -1
	finalized := false
	for i := range q.state.Entries {
		e := &q.state.Entries[i]
		if e.State == "pending" && (e.Attempts >= maxAttempts || (q.shield == nil && e.Created <= now-30*86400)) {
			e.State = "failed"
			e.Failure = "Not sent after 8 tries"
			if e.Attempts < maxAttempts {
				e.Failure = "Pattern expired before delivery"
			}
			if q.shield != nil {
				q.finishShield(*e)
			}
			finalized = true
		}
		if index < 0 && e.State == "pending" && !e.Excluded && e.Reason == "" && e.Next <= now {
			index = i
		}
	}
	if index < 0 {
		var err error
		if finalized {
			if q.shield != nil {
				err = q.persistBoth(q.persist, q.persistShield)
			} else {
				err = q.persist()
			}
		}
		q.mu.Unlock()
		return false, err
	}
	previousQueue := q.state
	previousQueue.Entries = cloneEntries(q.state.Entries)
	var previousShield shieldState
	if q.shield != nil {
		previousShield = cloneShieldState(q.shield.state)
	}
	rollback := func(cause error) (bool, error) {
		q.state = previousQueue
		if q.shield != nil {
			q.shield.state = previousShield
		}
		q.failClosed()
		// No request has started. Undo the reservation in both stores where
		// possible; never re-enable after an ambiguous write failure.
		if q.shield != nil {
			cause = errors.Join(cause, q.persistShield())
		}
		cause = errors.Join(cause, q.persist())
		q.mu.Unlock()
		return false, cause
	}
	e := &q.state.Entries[index]
	e.Attempts++
	e.Next = now + backoff(e.Attempts)
	if q.shield != nil {
		if err := q.reserveShield(*e); err != nil {
			return rollback(err)
		}
	}
	if err := q.persist(); err != nil {
		return rollback(err)
	}
	entry := *e
	wire, _, _ := Preview(e.Proposal)
	sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	q.cancel = cancel
	q.sending = true
	q.mu.Unlock()
	ok, retry, permanent, reason := q.deliver(sendCtx, wire, entry.Fingerprint)
	// Capture before our cleanup cancel: a timeout is a real attempt, a local
	// OFF/shutdown cancellation is not. A validated receipt always wins.
	locallyCancelled := !ok && errors.Is(sendCtx.Err(), context.Canceled)
	cancel()
	q.mu.Lock()
	defer q.mu.Unlock()
	q.sending = false
	q.cancel = nil
	if q.closed {
		defer q.closeStores()
	}
	if locallyCancelled {
		original := previousQueue.Entries[index]
		entry.Attempts, entry.Next = original.Attempts, original.Next
		if q.shield != nil {
			state := &q.shield.state
			state.DayAttempts, state.LastAttempt = previousShield.DayAttempts, previousShield.LastAttempt
			for i := range state.Entries {
				current := &state.Entries[i]
				if current.ExceptionID == entry.ExceptionID && current.Fingerprint == entry.Fingerprint {
					current.Attempts, current.Next = entry.Attempts, entry.Next
				}
			}
		}
	}
	if retry > 0 && !locallyCancelled {
		q.state.PauseUntil = q.now().Unix() + retry
	}
	if ok {
		entry.State = "sent"
		entry.Failure = ""
	} else if permanent {
		entry.State = "failed"
		entry.Failure = "Refused by the receiving service: " + reason
	} else if entry.Attempts >= maxAttempts {
		entry.State = "failed"
		entry.Failure = "Not sent after 8 tries"
	}
	for i := range q.state.Entries {
		e := &q.state.Entries[i]
		if e.ExceptionID == entry.ExceptionID && e.Fingerprint == entry.Fingerprint {
			e.State, e.Failure, e.Attempts, e.Next = entry.State, entry.Failure, entry.Attempts, entry.Next
		}
	}
	// The selected snapshot, not the mutable spool, owns the receipt.
	if q.shield != nil && !locallyCancelled {
		q.finishShield(entry)
	}
	if q.shield != nil {
		return ok, q.persistBoth(q.persist, q.persistShield)
	}
	return ok, q.persist()
}
func backoff(attempt int) int64 {
	d := int64(30) << uint(attempt-1)
	if d > 3600 {
		return 3600
	}
	return d
}
func (q *Queue) deliver(ctx context.Context, wire []byte, id string) (ok bool, retry int64, permanent bool, reason string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, q.endpoint, bytes.NewReader(wire))
	if err != nil {
		return false, 0, true, "invalid destination"
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "waf-community-client/1")
	res, err := q.client.Do(req)
	if err != nil {
		return false, 0, false, ""
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusAccepted {
		if res.StatusCode == 429 || res.StatusCode == 503 {
			retry = retrySeconds(res.Header.Get("Retry-After"), q.now())
		}
		permanent = res.StatusCode >= 400 && res.StatusCode < 500 && res.StatusCode != 429
		return false, retry, permanent, "HTTP " + strconv.Itoa(res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	if err != nil {
		return false, 0, false, ""
	}
	var receipt struct {
		Schema      string `json:"schema"`
		Fingerprint string `json:"fingerprint"`
	}
	if strictJSON(b, &receipt, 4096) != nil || receipt.Schema != "waf-profile-receipt/v1" || receipt.Fingerprint != id {
		return false, 0, false, ""
	}
	return true, 0, false, ""
}
func retrySeconds(raw string, now time.Time) int64 {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		if t, e := http.ParseTime(raw); e == nil {
			n = int64(t.Sub(now).Seconds())
		}
	}
	if n < 0 {
		return 0
	}
	if n > 31536000 {
		return 31536000
	}
	return n
}
