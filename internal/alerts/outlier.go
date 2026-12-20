package alerts

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"zoraxy-waf-plugin/internal/limitstats"
)

const (
	maxOutliersPerHost = 200
	maxOutlierKeys     = 5000
	outlierPrefix      = "field-outlier:"
)

type fieldOutlier struct {
	host       string
	at         time.Time
	pending    *Alert
	generation uint64
}
type fieldOutlierState struct {
	ready   chan struct{}
	keys    map[string]*fieldOutlier
	hosts   map[string]int
	dropped uint64
}

// FieldOutlierStats describes bounded in-memory outlier tracking. Dropped is
// the number of requests without a new key slot, not failed alert deliveries.
// Outstanding durable deliveries are reported by the existing Notifier.Stats.
type FieldOutlierStats struct {
	Keys    int    `json:"keys"`
	Pending int    `json:"pending"`
	Dropped uint64 `json:"dropped"`
}

func (n *Notifier) outlierStateLocked() *fieldOutlierState {
	if n.outliers == nil {
		n.outliers = &fieldOutlierState{ready: make(chan struct{}, 1), keys: make(map[string]*fieldOutlier), hosts: make(map[string]int)}
	}
	return n.outliers
}

// OutlierReady is a coalescing wakeup for the service's SINGLE alert loop.
// Select it alongside shutdown and the periodic tick, then call
// FlushFieldOutliers with the loop's cancellable context. Also flush on the
// periodic tick: a full outbox can temporarily leave pending metadata here.
// This component deliberately starts no unowned goroutine or timer.
func (n *Notifier) OutlierReady() <-chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.outlierStateLocked().ready
}

func outlierKey(host, path string) string {
	return fmt.Sprintf("%s%x", outlierPrefix, sha256.Sum256([]byte(host+"\x00"+path)))
}

// RecordFieldOutlier schedules a distinct "Unusual field count" alert without
// I/O on the request path. The caller has checked >=20 historical samples and
// learnedMax <=50% of the effective limit BEFORE updating its observation.
// Keys/cooldown are per host+NORMALISED path, never method or raw numeric ID.
// Full cooldown maps reject new keys rather than evicting active cooldowns.
func (n *Notifier) RecordFieldOutlier(host, method, path string, count, learnedMax, limit int, action string) {
	if !limitstats.ValidHost(host) || !limitstats.ValidMethod(method) || limit < 1 || limit > 10000 || count <= limit {
		return
	}
	switch action {
	case "blocked", "would_block", "allowed_partial", "fail_open", "fail_closed":
	default:
		return
	}
	p := limitstats.Normalise(path)
	if p == "" {
		return
	}
	count, learnedMax = limitstats.BoundedCount(count), limitstats.BoundedCount(learnedMax)
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.settings.Enabled {
		n.discardOutliersLocked()
		return
	}
	o := n.outlierStateLocked()
	now := n.now()
	key := outlierKey(host, p)
	n.pruneOutliersLocked(now)
	if e := o.keys[key]; e != nil {
		return
	} // pending or still in cooldown
	if last, seen := n.lastSent[key]; seen && now.Sub(last) < time.Duration(n.settings.CooldownMin)*time.Minute {
		return
	}
	if len(o.keys) >= maxOutlierKeys || o.hosts[host] >= maxOutliersPerHost {
		if o.dropped < ^uint64(0) {
			o.dropped++
		}
		return
	}
	a := &Alert{Key: key, Severity: "warning", Title: "Unusual field count",
		Message: fmt.Sprintf("%s %s %s: %d fields; learned maximum %d; effective limit %d. Action taken: %s.", Code(host), Code(method), Code(p), count, learnedMax, limit, action),
		Fields:  map[string]string{"host": strings.Clone(host), "method": strings.Clone(method), "path": p, "count": fmt.Sprint(count), "learned_max": fmt.Sprint(learnedMax), "limit": fmt.Sprint(limit), "action": action},
		Link:    n.linkerLocked().eventsURL(url.Values{"host": {host}, "method": {method}, "path": {p}, "limit_kind": {"fields"}})}
	o.keys[key] = &fieldOutlier{host: strings.Clone(host), at: now, pending: a, generation: n.settingsGeneration}
	o.hosts[host]++
	select {
	case o.ready <- struct{}{}:
	default:
	}
}

func (n *Notifier) discardOutliersLocked() {
	if n.outliers == nil {
		return
	}
	clear(n.outliers.keys)
	clear(n.outliers.hosts)
	select {
	case <-n.outliers.ready:
	default:
	}
}

// pruneOutliersLocked bounds BOTH the cooldown metadata and the existing
// lastSent map used by the outbox, including receipts loaded after restart.
// Pending records never expire here: they wait for space in the durable queue.
func (n *Notifier) pruneOutliersLocked(now time.Time) {
	o := n.outlierStateLocked()
	cooldown := time.Duration(n.settings.CooldownMin) * time.Minute
	// Remember restores lastSent from the journal. Reserve those same live
	// host/path slots here before admitting new keys, so a restart cannot
	// double the per-host/global cooldown capacity through a second map.
	for _, queued := range n.queue.Entries {
		a := queued.Alert
		if !strings.HasPrefix(a.Key, outlierPrefix) || now.Sub(a.Time) >= cooldown || o.keys[a.Key] != nil {
			continue
		}
		host, path := a.Fields["host"], a.Fields["path"]
		if !limitstats.ValidHost(host) || !limitstats.ValidPath(path) || outlierKey(host, path) != a.Key || len(o.keys) >= maxOutlierKeys || o.hosts[host] >= maxOutliersPerHost {
			continue
		}
		o.keys[a.Key] = &fieldOutlier{host: strings.Clone(host), at: a.Time, generation: n.settingsGeneration}
		o.hosts[host]++
	}
	for key, e := range o.keys {
		// Apply may disable then reenable between service iterations. Never replay
		// a previously staged message across a settings generation change.
		if e.generation != n.settingsGeneration {
			e.pending = nil
		}
		at := e.at
		if n.lastSent[key].After(at) {
			at = n.lastSent[key]
		}
		if e.pending == nil && now.Sub(at) >= cooldown {
			delete(o.keys, key)
			o.hosts[e.host]--
			if o.hosts[e.host] == 0 {
				delete(o.hosts, e.host)
			}
		}
	}
	for key, at := range n.lastSent {
		if strings.HasPrefix(key, outlierPrefix) && now.Sub(at) >= cooldown {
			delete(n.lastSent, key)
		}
	}
}

// FlushFieldOutliers is the background side of RecordFieldOutlier. It stages
// immutable messages through the EXISTING bounded durable outbox, persists
// before network I/O, then spends its existing 200-target per-drain budget.
// It serializes with Tick. A full outbox leaves pending records for a later
// periodic flush; it never bypasses persistence or calls a sink directly.
//
// The existing budget is per drain invocation, not a wall-clock rate limit.
// A stricter shared Tick/wakeup rate budget requires a delivery-layer change.
func (n *Notifier) FlushFieldOutliers(ctx context.Context) {
	n.tickMu.Lock()
	defer n.tickMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	n.mu.Lock()
	o := n.outlierStateLocked()
	select {
	case <-o.ready:
	default:
	}
	if !n.settings.Enabled {
		n.discardOutliersLocked()
		n.mu.Unlock()
		return
	}
	now := n.now()
	n.pruneOutliersLocked(now)
	keys := make([]string, 0, len(o.keys))
	for key, e := range o.keys {
		if e.pending != nil {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	// queueAlertsLocked treats its input as the complete set of live expiry
	// warnings. An outlier-only flush must preserve unrelated one-shot
	// entries/legacy receipts until the next ordinary Tick evaluates them.
	// Entries + legacy are already bounded to 256; at most 256 new alerts
	// make this transient slice bounded to 512, never attacker-sized.
	batch := make([]Alert, 0, maxQueuedAlerts+min(len(keys), maxQueuedAlerts))
	for _, e := range n.queue.Entries {
		if onceAlert(e.Alert.Key) && !now.After(e.Until) {
			batch = append(batch, e.Alert)
		}
	}
	for key, at := range n.queue.Legacy {
		if now.Sub(at) <= 373*24*time.Hour {
			batch = append(batch, Alert{Key: key})
		}
	}
	for _, key := range keys[:min(len(keys), maxQueuedAlerts)] {
		batch = append(batch, *o.keys[key].pending)
	}
	n.queueAlertsLocked(batch, n.settings, now)
	// Admission, not delivery success, transfers ownership to the journal.
	for _, e := range n.queue.Entries {
		if v := o.keys[e.Alert.Key]; v != nil && v.pending != nil {
			v.pending = nil
		}
	}
	_ = n.saveAlertsLocked() // drain refuses network I/O until persistence succeeds
	n.mu.Unlock()
	n.drainAlerts(ctx, now)
}

func (n *Notifier) FieldOutlierStats() FieldOutlierStats {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.settings.Enabled {
		n.discardOutliersLocked()
	}
	if n.outliers == nil {
		return FieldOutlierStats{}
	}
	n.pruneOutliersLocked(n.now())
	st := FieldOutlierStats{Keys: len(n.outliers.keys), Dropped: n.outliers.dropped}
	for _, e := range n.outliers.keys {
		if e.pending != nil {
			st.Pending++
		}
	}
	return st
}
