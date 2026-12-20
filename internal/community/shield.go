package community

// Per-exception choices and receipts live outside the bounded transport spool.
import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"path/filepath"
	"reflect"
	"sort"
	"time"
)

const maxShieldBytes = 8 * 1024 * 1024
const maxShieldReceipts = 2000 // >= the 1000-entry ledger; live fingerprints are never evicted
var ErrShieldCapacity = errors.New("More than 1000 exceptions: automatic sharing is paused.")

func cloneShieldState(state shieldState) shieldState {
	state.Entries = cloneEntries(state.Entries)
	receipts := make(map[string]int64, len(state.Receipts))
	for fingerprint, at := range state.Receipts {
		receipts[fingerprint] = at
	}
	state.Receipts = receipts
	return state
}

type ShieldChoice struct {
	Service  string `json:"service,omitempty"`
	Hide     []int  `json:"hide,omitempty"`
	Excluded bool   `json:"excluded,omitempty"`
	Retry    bool   `json:"retry,omitempty"`
}
type ShieldCandidate struct {
	Revision string
	ID       string
	Proposal Proposal
	Reason   string
	Services []string
}
type shieldState struct {
	Schema          string           `json:"schema"`
	Endpoint        string           `json:"endpoint"`
	Enabled         bool             `json:"enabled"`
	Initialized     bool             `json:"initialized"`
	NoticeDismissed bool             `json:"notice_dismissed"`
	NotBefore       int64            `json:"not_before"`
	NightStart      int64            `json:"night_start"`
	UTCDay          string           `json:"utc_day"`
	DayAttempts     int              `json:"day_attempts"`
	LastAttempt     int64            `json:"last_attempt"`
	PauseUntil      int64            `json:"pause_until"`
	Entries         []QueueEntry     `json:"entries"`
	Receipts        map[string]int64 `json:"receipts"`
}
type shieldStore struct {
	store *diskStore
	state shieldState
}

func (q *Queue) StartShield() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return ErrStore
	}
	if q.shield != nil {
		return nil
	}
	store, err := openStore(filepath.Join(filepath.Dir(q.store.path), "shield-state.json"))
	if err != nil {
		return err
	}
	state := shieldState{Schema: "waf-community-shield/v1", Endpoint: q.endpoint, Enabled: true, Entries: []QueueEntry{}, Receipts: map[string]int64{}}
	b, err := store.read(maxShieldBytes)
	if err == nil && b != nil {
		// Ledgers written by early preview builds stored `"rules":null` for
		// local-only entries; read them as an empty list (rewritten on save).
		b = bytes.ReplaceAll(b, []byte(`"rules":null`), []byte(`"rules":[]`))
		err = strictJSON(b, &state, maxShieldBytes)
		normalized, e := canonical(state)
		if e != nil || !bytes.Equal(b, normalized) {
			err = ErrStore
		}
		if state.Schema != "waf-community-shield/v1" || state.Endpoint != q.endpoint || state.Entries == nil || len(state.Entries) > 1000 || state.Receipts == nil || len(state.Receipts) > maxShieldReceipts || state.DayAttempts < 0 || state.DayAttempts > 30 || state.NotBefore < 0 || state.NightStart < 0 || state.PauseUntil < 0 || state.LastAttempt < 0 {
			err = ErrStore
		}
		ids := map[string]bool{}
		for _, entry := range state.Entries {
			if entry.ExceptionID == "" || ids[entry.ExceptionID] || entry.Attempts < 0 || entry.Attempts > 8 || entry.Next < 0 || entry.Created < 1 {
				err = ErrStore
			}
			ids[entry.ExceptionID] = true
			if entry.Body != "" {
				wire, fp, e := Preview(entry.Proposal)
				if e != nil || string(wire) != entry.Body || fp != entry.Fingerprint {
					err = ErrStore
				}
			}
		}
	}
	if err != nil {
		store.close()
		return ErrStore
	}
	// Existing ledgers require BOTH durable flags to allow sending. A failed
	// paired write may have disabled only the surviving store. Fresh migrations
	// still default ON regardless of the old manual-consent spool flag.
	if b != nil {
		state.Enabled = state.Enabled && q.state.Enabled
	}
	// Adopt transport receipts before the spool is reused.
	for _, entry := range q.state.Entries {
		if entry.State == "sent" {
			state.Receipts[entry.Fingerprint] = entry.Created
		}
	}
	// The spool can have the confirmed send while the ledger still contains
	// the unconfirmed or the rebased proposal, if the process stopped between
	// the two writes.
	for _, entry := range q.state.Entries {
		if entry.State != "sent" || entry.ExceptionID == "" {
			continue
		}
		// The spool validates the proposal and fingerprint, not its stored body.
		wire, _, err := Preview(entry.Proposal)
		if err != nil || string(wire) != entry.Body {
			continue
		}
		for i := range state.Entries {
			state.restoreConfirmedSend(&state.Entries[i], entry)
			state.restoreConfirmedRebase(&state.Entries[i], entry)
		}
	}
	trimReceipts(state.Receipts, state.Entries)
	q.shield = &shieldStore{store: store, state: state}
	q.state.Enabled = state.Enabled
	if err := q.persistShield(); err != nil {
		store.close()
		q.shield = nil
		return err
	}
	if err := q.persist(); err != nil {
		store.close()
		q.shield = nil
		return err
	}
	return nil
}
func (q *Queue) persistShield() error {
	// Local-only entries carry an empty proposal. The strict reader rejects
	// JSON null, so never persist a nil rule list.
	for i := range q.shield.state.Entries {
		if q.shield.state.Entries[i].Proposal.Rules == nil {
			q.shield.state.Entries[i].Proposal.Rules = []int{}
		}
	}
	if err := q.shield.store.write(q.shield.state, maxShieldBytes); err != nil {
		q.failClosed()
		return err
	}
	return nil
}
func trimReceipts(receipts map[string]int64, entries []QueueEntry) {
	if len(receipts) <= maxShieldReceipts {
		return
	}
	live := map[string]bool{}
	for _, entry := range entries {
		live[entry.Fingerprint] = true
	}
	keys := []string{}
	for key := range receipts {
		if !live[key] {
			keys = append(keys, key)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if receipts[keys[i]] == receipts[keys[j]] {
			return keys[i] < keys[j]
		}
		return receipts[keys[i]] < receipts[keys[j]]
	})
	for _, key := range keys[:min(len(keys), len(receipts)-maxShieldReceipts)] {
		delete(receipts, key)
	}
}

// Some zones normalize the missing spring-forward 02:00 backwards to 01:00.
// Use the first real hour inside the advertised window, never the earlier hour.
func shieldWindowStart(day time.Time, offset int) time.Time {
	start := time.Date(day.Year(), day.Month(), day.Day()+offset, 2, 0, 0, 0, day.Location())
	if start.Hour() < 2 {
		start = time.Date(day.Year(), day.Month(), day.Day()+offset, 3, 0, 0, 0, day.Location())
	}
	return start
}

// The first window's START must be at least 12 hours after backfill.
func firstShieldNight(now time.Time) time.Time {
	threshold := now.Add(12 * time.Hour)
	start := shieldWindowStart(threshold, 0)
	if start.Before(threshold) {
		start = shieldWindowStart(threshold, 1)
	}
	return start
}
func shieldNight(day time.Time) time.Time {
	start := shieldWindowStart(day, 0)
	end := time.Date(day.Year(), day.Month(), day.Day(), 4, 0, 0, 0, day.Location()).Add(-10 * time.Minute)
	seconds := int64(end.Sub(start) / time.Second)
	if seconds < 1 {
		return end
	}
	n, err := rand.Int(rand.Reader, big.NewInt(seconds))
	if err != nil {
		return end
	}
	return start.Add(time.Duration(n.Int64()) * time.Second)
}

// q.mu held. Jitter is persisted per local night, not rerolled by retries.
func (q *Queue) schedule(at time.Time) int64 {
	state := &q.shield.state
	if at.Unix() < state.NotBefore {
		at = time.Unix(state.NotBefore, 0).In(at.Location())
	}
	if at.Hour() >= 4 {
		at = shieldWindowStart(at, 1)
	}
	night := time.Unix(state.NightStart, 0).In(at.Location())
	if night.Format("2006-01-02") != at.Format("2006-01-02") {
		// Daily jitter derived from the random initial slot is stable across
		// restarts and cannot be rerolled by a future Retry-After calculation.
		start := shieldWindowStart(at, 0)
		end := time.Date(at.Year(), at.Month(), at.Day(), 4, 0, 0, 0, at.Location()).Add(-10 * time.Minute)
		span := int64(end.Sub(start) / time.Second)
		hash := sha256.Sum256([]byte(night.Format(time.RFC3339) + "/" + at.Format("2006-01-02")))
		night = start
		if span > 0 {
			night = start.Add(time.Duration(binary.LittleEndian.Uint64(hash[:8])%uint64(span)) * time.Second)
		}
	}
	result := night.Unix()
	if result < at.Unix() {
		result = at.Unix()
	}
	return result
}

func onlyProfileVersionChanged(a, b Proposal) bool {
	if a.ProfileVersion == b.ProfileVersion {
		return false
	}
	b.ProfileVersion = a.ProfileVersion
	return reflect.DeepEqual(a, b)
}

func (q *Queue) Reconcile(candidates []ShieldCandidate) (err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.shield == nil {
		return ErrStore
	}
	previous := cloneShieldState(q.shield.state)
	defer func() {
		if err != nil {
			q.shield.state = previous
			if !q.state.Enabled {
				q.shield.state.Enabled = false
			}
		}
	}()
	if len(candidates) > 1000 {
		return ErrShieldCapacity
	}
	state := &q.shield.state
	initial := !state.Initialized
	if initial {
		state.Initialized = true
		state.NotBefore = firstShieldNight(q.now()).Unix()
		state.NightStart = shieldNight(time.Unix(state.NotBefore, 0).In(q.now().Location())).Unix()
	}
	byID := map[string]QueueEntry{}
	for _, e := range state.Entries {
		byID[e.ExceptionID] = e
	}
	next := []QueueEntry{}
	seen := map[string]bool{}
	for _, candidate := range candidates {
		if candidate.ID == "" || seen[candidate.ID] {
			return ErrStore
		}
		seen[candidate.ID] = true
		e, exists := byID[candidate.ID]
		if !exists {
			e = QueueEntry{ExceptionID: candidate.ID, Created: q.now().Unix()}
		}
		wire, fp, err := Preview(candidate.Proposal)
		if candidate.Reason != "" {
			wire = nil
			fp = ""
		} else if err != nil {
			return err
		}
		if e.Fingerprint != "" && candidate.Reason == "" && e.Reason == "" && candidate.Revision == e.Revision &&
			(e.LastSent == e.Fingerprint || state.Receipts[e.Fingerprint] > 0) && onlyProfileVersionChanged(e.Proposal, candidate.Proposal) {
			// The receipt belongs to the original wire bytes, not the new base version.
			fp = e.Fingerprint
			e.Next = 0
		}
		if fp != e.Fingerprint || candidate.Reason != e.Reason || candidate.Revision != e.Revision || !exists {
			e.Revision = candidate.Revision
			e.Fingerprint = fp
			e.Proposal = candidate.Proposal
			e.Reason = candidate.Reason
			e.Body = string(wire)
			e.State = "pending"
			e.Attempts = 0
			e.Failure = ""
			e.Next = q.schedule(firstShieldNight(q.now()))
			state.NoticeDismissed = false
		}
		e.Services = append([]string{}, candidate.Services...)
		if candidate.Reason != "" {
			e.State = "local"
			e.Proposal = Proposal{}
		}
		if fp != "" && (e.LastSent == fp || state.Receipts[fp] > 0) {
			e.State = "sent"
			e.LastSent = fp
			e.Failure = ""
		}
		next = append(next, e)
	}
	if !initial && reflect.DeepEqual(state.Entries, next) {
		return nil
	}
	state.Entries = next
	return q.persistShield()
}
func (q *Queue) Choices() map[string]ShieldChoice {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := map[string]ShieldChoice{}
	if q.shield == nil {
		return out
	}
	for _, e := range q.shield.state.Entries {
		if e.Choice != nil {
			choice := *e.Choice
			choice.Hide = append([]int{}, choice.Hide...)
			out[e.ExceptionID] = choice
		}
	}
	return out
}
func (q *Queue) Choose(id string, choice ShieldChoice) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.shield == nil {
		return ErrStore
	}
	for i := range q.shield.state.Entries {
		e := &q.shield.state.Entries[i]
		if e.ExceptionID != id {
			continue
		}
		if e.State == "sent" && !(e.Excluded && !choice.Excluded && !choice.Retry) {
			return errors.New("Sent patterns cannot be retracted here. Before approval, the maintainer can reject a pattern and close and empty its issue.")
		}
		previous := *e
		if choice.Retry {
			if e.State != "failed" {
				return errors.New("This pattern is not waiting for a manual retry.")
			}
			e.Attempts = 0
			e.Failure = ""
			e.State = "pending"
			e.Next = q.schedule(q.now())
		}
		choice.Retry = false
		choice.Hide = append([]int{}, choice.Hide...)
		e.Choice = &choice
		e.Excluded = choice.Excluded
		if err := q.persistShield(); err != nil {
			*e = previous
			return err
		}
		return nil
	}
	return errors.New("Exception no longer exists.")
}
func (q *Queue) DismissNotice() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.shield == nil {
		return ErrStore
	}
	q.shield.state.NoticeDismissed = true
	return q.persistShield()
}

// Backlog stays in the ledger even when the transport spool is full.
func (q *Queue) prepareShield() (bool, error) {
	state := &q.shield.state
	now := q.now()
	if !state.Enabled || !state.Initialized || now.Unix() < state.NotBefore || now.Hour() < 2 || now.Hour() >= 4 || state.PauseUntil > now.Unix() {
		return false, nil
	}
	day := now.UTC().Format("2006-01-02")
	if state.UTCDay != "" && day < state.UTCDay {
		return false, nil
	}
	if state.UTCDay != day {
		state.UTCDay = day
		state.DayAttempts = 0
	}
	if state.DayAttempts >= 30 || now.Unix() < state.LastAttempt+10 {
		return false, nil
	}
	if q.schedule(now) > now.Unix() {
		return false, nil
	}
	for _, index := range shieldOrder(state.Entries, state.Receipts) {
		entry := state.Entries[index]
		if entry.Next > now.Unix() {
			continue
		}
		if entry.LastSent == entry.Fingerprint || state.Receipts[entry.Fingerprint] > 0 {
			continue
		}
		q.state.Entries = []QueueEntry{entry}
		q.state.PauseUntil = state.PauseUntil
		return true, nil
	}
	return false, nil
}
func (q *Queue) reserveShield(entry QueueEntry) error {
	state := &q.shield.state
	state.DayAttempts++
	state.LastAttempt = q.now().Unix()
	for i := range state.Entries {
		if state.Entries[i].ExceptionID == entry.ExceptionID && state.Entries[i].Fingerprint == entry.Fingerprint {
			state.Entries[i].Attempts = entry.Attempts
			state.Entries[i].Next = entry.Next
		}
	}
	return q.persistShield()
}

// Mark the ledger entry sent when the spool confirms the same bytes.
func (state *shieldState) restoreConfirmedSend(e *QueueEntry, entry QueueEntry) {
	if entry.State != "sent" || e.ExceptionID != entry.ExceptionID || e.Fingerprint != entry.Fingerprint ||
		e.Reason != "" || e.Revision != entry.Revision || e.State == "sent" {
		return
	}
	e.LastSent, e.State, e.Next = entry.Fingerprint, "sent", 0
	e.Attempts, e.Failure = entry.Attempts, entry.Failure
}

// Restore the exact acknowledged bytes without replacing current choices.
func (state *shieldState) restoreConfirmedRebase(e *QueueEntry, entry QueueEntry) {
	if entry.State != "sent" || e.ExceptionID != entry.ExceptionID || e.Fingerprint == entry.Fingerprint ||
		e.Reason != "" || e.Revision != entry.Revision || e.LastSent == e.Fingerprint ||
		state.Receipts[e.Fingerprint] > 0 || !onlyProfileVersionChanged(entry.Proposal, e.Proposal) {
		return
	}
	e.Proposal, e.Fingerprint, e.Body = entry.Proposal, entry.Fingerprint, entry.Body
	e.LastSent, e.State, e.Next = entry.Fingerprint, "sent", 0
	e.Attempts, e.Failure = entry.Attempts, entry.Failure
}

func (q *Queue) finishShield(entry QueueEntry) {
	state := &q.shield.state
	state.PauseUntil = q.state.PauseUntil
	if entry.State == "sent" {
		state.Receipts[entry.Fingerprint] = q.now().Unix()
	}
	for i := range state.Entries {
		e := &state.Entries[i]
		if e.ExceptionID != entry.ExceptionID {
			continue
		}
		if e.Fingerprint != entry.Fingerprint {
			state.restoreConfirmedRebase(e, entry)
			continue
		}
		if entry.State == "sent" {
			e.LastSent = entry.Fingerprint
		}
		e.State = entry.State
		e.Attempts = entry.Attempts
		e.Failure = entry.Failure
		due := entry.Next
		if due < state.PauseUntil {
			due = state.PauseUntil
		}
		e.Next = q.schedule(time.Unix(due, 0).In(q.now().Location()))
	}
	if entry.State == "sent" {
		trimReceipts(state.Receipts, state.Entries)
	}
}
func (q *Queue) ShieldStatus() (bool, []QueueEntry) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.shield == nil {
		return false, cloneEntries(q.state.Entries)
	}
	state := &q.shield.state
	entries := cloneEntries(state.Entries)
	now := q.now()
	q.projectShieldSchedule(entries)
	for i := range entries {
		e := &entries[i]
		switch {
		case e.Fingerprint != "" && (e.LastSent == e.Fingerprint || state.Receipts[e.Fingerprint] > 0):
			e.State = "sent"
			e.DisplayState = "Sent"
		case e.Excluded:
			e.DisplayState = "Stays local"
			e.Reason = "you chose not to share"
		case e.Reason != "":
			e.DisplayState = "Stays local"
		case !state.Enabled:
			e.DisplayState = "Paused"
		case e.State == "failed":
			e.DisplayState = "Not sent"
		case e.Attempts > 0 || state.PauseUntil > now.Unix():
			e.DisplayState = "Waiting"
			if e.Next < state.PauseUntil {
				e.Next = state.PauseUntil
			}
			if e.Next < now.Unix() {
				e.Next = now.Unix()
			}
			e.Next = q.schedule(time.Unix(e.Next, 0).In(now.Location()))
		default:
			e.DisplayState = "Shared tonight"
			if e.Schedule != "tonight (02:00–04:00)" {
				e.DisplayState = "Later night"
			}
		}
	}
	waiting := false
	for _, e := range entries {
		if e.State == "pending" && !e.Excluded && e.Reason == "" {
			waiting = true
		}
	}
	return state.Enabled && waiting, entries
}
