package alerts

// The automatic alert outbox stores immutable messages and opaque destination
// receipts, never SMTP settings or webhook credentials. All methods ending in
// Locked require n.mu. Tick owns tickMu; Apply can cancel a running send.
import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxQueuedAlerts        = 256
	maxAlertBytes          = 32 * 1024
	maxAlertStateBytes     = 16 * 1024 * 1024
	maxAlertTargetsPerTick = 200
	alertRetryLifetime     = 24 * time.Hour
	deliveryPending        = "pending"
	deliveryAccepted       = "accepted"
	deliveryUnknown        = "unknown"
	deliveryCancelled      = "cancelled"
)

type queuedAlert struct {
	Alert   Alert             `json:"alert"`
	Targets map[string]string `json:"targets"`
	Next    time.Time         `json:"next"`
	Until   time.Time         `json:"until"`
}
type alertJournal struct {
	Limits  *limitReportState    `json:"limit_reports,omitempty"`
	Version int                  `json:"delivery_version"`
	Entries []*queuedAlert       `json:"entries"`
	Legacy  map[string]time.Time `json:"legacy,omitempty"`
	Notice  string               `json:"notice,omitempty"`
	dirty   bool
}

func onceAlert(key string) bool { return strings.HasPrefix(key, "exception:") }
func (e *queuedAlert) complete() bool {
	for _, status := range e.Targets {
		if status != deliveryAccepted && status != deliveryCancelled {
			return false
		}
	}
	return true
}

func (n *Notifier) queueProblemLocked(message string) {
	// Never log remote errors, addresses, payloads, paths or settings here.
	if n.queueErr != message {
		log.Print(message)
	}
	n.queueErr = message
}
func (n *Notifier) rememberAlertsLocked(path string) {
	n.statePath = path
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		n.blockAlertJournalLocked()
		return
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxAlertStateBytes+1))
	if err != nil || len(b) > maxAlertStateBytes {
		n.blockAlertJournalLocked()
		return
	}
	var header struct {
		Version int `json:"delivery_version"`
	}
	if json.Unmarshal(b, &header) != nil || strings.TrimSpace(string(b)) == "null" {
		n.blockAlertJournalLocked()
		return
	}
	var j alertJournal
	if header.Version == 0 {
		if json.Unmarshal(b, &j.Legacy) != nil || len(j.Legacy) > maxQueuedAlerts {
			n.blockAlertJournalLocked()
			return
		}
		for key := range j.Legacy {
			if !onceAlert(key) {
				delete(j.Legacy, key)
			}
		}
		j.Version = 1
		j.dirty = true
	} else {
		if header.Version != 1 || json.Unmarshal(b, &j) != nil || len(j.Entries)+len(j.Legacy) > maxQueuedAlerts || !validLimitState(j.Limits) {
			n.blockAlertJournalLocked()
			return
		}
		for _, e := range j.Entries {
			if e == nil || len(e.Targets) > 200 || e.Alert.Key == "" || e.Until.IsZero() {
				n.blockAlertJournalLocked()
				return
			}
			a, _ := json.Marshal(e.Alert)
			if len(a) > maxAlertBytes {
				n.blockAlertJournalLocked()
				return
			}
			for key, status := range e.Targets {
				if len(key) != 67 || !strings.HasPrefix(key, "v1:") || (status != deliveryPending && status != deliveryAccepted && status != deliveryUnknown && status != deliveryCancelled) {
					n.blockAlertJournalLocked()
					return
				}
			}
		}
	}
	n.queue = j
	for _, e := range j.Entries {
		if !onceAlert(e.Alert.Key) && !strings.HasPrefix(e.Alert.Key, "limit-report:") && e.Alert.Time.After(n.lastSent[e.Alert.Key]) {
			n.lastSent[e.Alert.Key] = e.Alert.Time
		}
	}
}
func (n *Notifier) blockAlertJournalLocked() {
	n.queueBlocked = true
	n.queueProblemLocked("Alert delivery state unreadable or unsupported; automatic delivery paused (receipt status unknown).")
}

func (n *Notifier) saveAlertsLocked() error {
	if n.queueBlocked {
		return errors.New("alert delivery state unavailable")
	}
	if !n.queue.dirty {
		return nil
	}
	n.queue.Version = 1
	if n.statePath != "" {
		b, err := json.Marshal(n.queue)
		if err == nil && len(b) > maxAlertStateBytes {
			err = errors.New("state capacity exceeded")
		}
		if err == nil {
			write := n.writeAlertState
			if write == nil {
				write = writeAlertJournal
			}
			err = write(n.statePath, b)
		}
		if err != nil {
			n.queueProblemLocked("Alert delivery state not saved; automatic delivery paused until persistence succeeds.")
			return errors.New("alert delivery state not saved")
		}
	}
	n.queue.dirty = false
	n.queueErr = ""
	return nil
}
func writeAlertJournal(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".alert-state-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(b); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Removed targets are cancelled permanently for already queued messages. A new
// address never inherits old messages. Disabled alerts do not resume old retries.
func (n *Notifier) reconcileQueueLocked(s Settings) {
	receivers, err := reportReceivers(s)
	// Invalid destinations pause sends, but must never defeat an explicit opt-out.
	current := map[string]bool{}
	for _, r := range receivers {
		for _, d := range r.targets {
			current[d.Key] = true
		}
	}
	for _, e := range n.queue.Entries {
		disabled := !s.Enabled && !strings.HasPrefix(e.Alert.Key, "limit-report:") || onceAlert(e.Alert.Key) && s.ExceptionExpiryDays == 0 || e.Alert.Key == "engine" && !s.EngineHealth || (e.Alert.Key == "burst" || e.Alert.Key == "burst-end") && s.BurstCount == 0
		for key, status := range e.Targets {
			if status != deliveryAccepted && status != deliveryCancelled && (disabled || err == nil && !current[key]) {
				e.Targets[key] = deliveryCancelled
				n.queue.dirty = true
				n.queue.Notice = "Some queued alert destinations were cancelled by configuration; they were not confirmed delivered."
			}
		}
	}
	if n.queue.dirty {
		_ = n.saveAlertsLocked()
	}
}

func (n *Notifier) queueAlertsLocked(pending []Alert, s Settings, now time.Time) {
	if n.queueBlocked {
		return
	}
	live := map[string]bool{}
	for _, a := range pending {
		if onceAlert(a.Key) {
			live[a.Key] = true
		}
	}
	kept := n.queue.Entries[:0]
	for _, e := range n.queue.Entries {
		once := onceAlert(e.Alert.Key)
		expired := (now.After(e.Until) || !once && now.Equal(e.Until)) && !strings.HasPrefix(e.Alert.Key, "limit-report:")
		remove := expired || once && s.Enabled && s.ExceptionExpiryDays > 0 && !live[e.Alert.Key] || !once && e.complete()
		if remove {
			if !e.complete() {
				n.queue.Notice = "Some queued alerts expired or left their warning threshold without confirmed delivery."
			}
			n.queue.dirty = true
		} else {
			kept = append(kept, e)
		}
	}
	clear(n.queue.Entries[len(kept):])
	n.queue.Entries = kept
	for key, at := range n.queue.Legacy {
		if now.Sub(at) > 373*24*time.Hour || s.Enabled && s.ExceptionExpiryDays > 0 && !live[key] {
			delete(n.queue.Legacy, key)
			n.queue.dirty = true
		}
	}
	if !s.Enabled {
		_ = n.saveAlertsLocked()
		return
	}
	receivers, err := reportReceivers(s)
	if err != nil {
		n.queueProblemLocked("Alert destinations invalid; automatic delivery paused.")
		return
	}
	for _, a := range pending {
		once := onceAlert(a.Key)
		if _, old := n.queue.Legacy[a.Key]; old {
			continue
		}
		// A recovery/new outage supersedes unresolved opposite engine messages.
		// Do not later tell B an old outage after B already received its recovery,
		// and never coalesce a fresh outage into an earlier accepted one at A.
		if a.Key == "engine" {
			for _, e := range n.queue.Entries {
				if e.Alert.Key != "engine" || e.Alert.Severity == a.Severity {
					continue
				}
				for key, status := range e.Targets {
					if status == deliveryPending || status == deliveryUnknown {
						e.Targets[key] = deliveryCancelled
						n.queue.dirty = true
						n.queue.Notice = "Older engine alerts were superseded without confirmed delivery to every destination."
					}
				}
			}
		}
		exists := false
		for _, e := range n.queue.Entries {
			if e.Alert.Key == a.Key && (once || a.Key == "engine" && !e.complete() && e.Alert.Severity == a.Severity) {
				exists = true
				break
			}
		}
		if exists {
			continue
		}
		if last, seen := n.lastSent[a.Key]; seen && !once && a.Key != "engine" && a.Key != "burst-end" && now.Sub(last) < time.Duration(s.CooldownMin)*time.Minute {
			continue
		}
		a.Version, a.Time, a.Source = 1, now.UTC(), n.source
		b, err := json.Marshal(a)
		if err != nil || len(b) > maxAlertBytes || len(n.queue.Entries)+len(n.queue.Legacy) >= maxQueuedAlerts {
			n.queue.Notice = "Alert queue capacity exceeded; some new alerts were not queued."
			n.queue.dirty = true
			continue
		}
		// Deep copy the entire payload, including future structured alert fields.
		var frozen Alert
		_ = json.Unmarshal(b, &frozen)
		e := &queuedAlert{Alert: frozen, Targets: map[string]string{}, Until: now.Add(alertRetryLifetime)}
		if once {
			if expiry, err := time.Parse(time.RFC3339, a.Fields["expires_at"]); err == nil {
				e.Until = expiry.Add(expiredAlertWindow)
			}
		}
		for _, r := range receivers {
			for _, d := range r.targets {
				e.Targets[d.Key] = deliveryPending
			}
		}
		if len(e.Targets) == 0 {
			continue
		}
		n.queue.Entries = append(n.queue.Entries, e)
		n.queue.dirty = true
		if !once {
			n.lastSent[a.Key] = now
		}
		if a.Key == "burst" {
			n.burstSent = true
		}
	}
}

func (n *Notifier) drainAlerts(parent context.Context, now time.Time) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	n.mu.Lock()
	if n.settings.Enabled {
		if _, err := reportReceivers(n.settings); err != nil {
			n.queueProblemLocked("Alert destinations invalid; automatic delivery paused.")
			n.mu.Unlock()
			return
		}
		if n.queueErr == "Alert destinations invalid; automatic delivery paused." {
			n.queueErr = ""
		}
	}
	if !n.settings.Enabled || n.queueBlocked || n.saveAlertsLocked() != nil {
		n.mu.Unlock()
		return
	}
	n.deliveryCancel = cancel
	generation := n.settingsGeneration
	entries := append([]*queuedAlert(nil), n.queue.Entries...)
	n.mu.Unlock()
	defer func() { n.mu.Lock(); n.deliveryCancel = nil; n.mu.Unlock() }()
	budget := maxAlertTargetsPerTick
	for _, e := range entries {
		n.mu.Lock()
		if ctx.Err() != nil || generation != n.settingsGeneration || budget == 0 {
			n.mu.Unlock()
			return
		}
		if e.complete() || now.Before(e.Next) {
			n.mu.Unlock()
			continue
		}
		s := n.settings.Clone()
		n.mu.Unlock()
		previous := map[string]string{}
		var previousNext time.Time
		_, _ = n.deliverTargets(ctx, s, e.Alert,
			func(t ReportTarget) bool {
				n.mu.Lock()
				defer n.mu.Unlock()
				status, ok := e.Targets[t.Key]
				return !ok || status == deliveryAccepted || status == deliveryCancelled
			},
			func(t ReportTarget) error {
				n.mu.Lock()
				defer n.mu.Unlock()
				// Even if Apply cancelled it concurrently, record a confirmed acceptance.
				e.Targets[t.Key] = deliveryAccepted
				// A success alone imposes no cooldown on still-unattempted targets.
				// Preserve a previous failure's cooldown, if there was one.
				e.Next = previousNext
				n.queue.dirty = true
				return n.saveAlertsLocked()
			},
			func(t ReportTarget) error {
				n.mu.Lock()
				defer n.mu.Unlock()
				if ctx.Err() != nil || generation != n.settingsGeneration || budget == 0 {
					return errors.New("automatic delivery stopped")
				}
				previous[t.Key], previousNext = e.Targets[t.Key], e.Next
				if strings.HasPrefix(e.Alert.Key, "limit-report:") {
					l := n.limitStateLocked()
					if l.DeliveryMinute.IsZero() || !now.Before(l.DeliveryMinute.Add(time.Minute)) {
						l.DeliveryMinute = now
						l.Deliveries = 0
					}
					if l.Deliveries >= maxAlertTargetsPerTick {
						return errors.New("limit report minute delivery budget exhausted")
					}
					l.Deliveries++
				}
				// Persist intent BEFORE network I/O. A crash leaves explicit unknown,
				// with cooldown. A receipt restores the previous retry deadline.
				e.Targets[t.Key] = deliveryUnknown
				e.Next = now.Add(time.Duration(s.CooldownMin) * time.Minute)
				n.queue.dirty = true
				if err := n.saveAlertsLocked(); err != nil {
					// This attempt never reached the network. Do not invent uncertainty.
					e.Targets[t.Key], e.Next = previous[t.Key], previousNext
					n.queue.dirty = true
					return err
				}
				budget--
				return nil
			},
			func(t ReportTarget, err error) error {
				n.mu.Lock()
				defer n.mu.Unlock()
				var unknown *mailDeliveryUnknown
				// A later rejection cannot resolve an earlier ambiguous acceptance.
				if e.Targets[t.Key] != deliveryCancelled && previous[t.Key] != deliveryUnknown && !errors.As(err, &unknown) {
					e.Targets[t.Key] = deliveryPending
				}
				n.queue.dirty = true
				return n.saveAlertsLocked()
			})
		n.mu.Lock()
		failed := n.queue.dirty // a failed acknowledgement must persist before further sends
		n.mu.Unlock()
		if failed {
			return
		}
	}
}
