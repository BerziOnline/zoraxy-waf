package alerts

// Scheduled reports acknowledge destinations, not entire e-mail recipient
// lists. Each address gets its own SMTP transaction: a later retry cannot
// deliver again to addresses whose DATA was already accepted.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// ReportTarget is an opaque acknowledgement identity. SinkID remains the
// configured receiver ID; Key additionally binds the destination. It contains
// neither an address nor a webhook URL/token. Changing a name, credentials or
// recipient-list order does not invalidate acknowledgements. A changed webhook
// URL/type or a new e-mail address does. SMTP account/server changes alone do
// not resend mail to an address that already accepted this report.
type ReportTarget struct {
	Key    string
	SinkID string
}

// ReportDelivery counts destinations in one immutable settings snapshot: one
// per distinct address in each e-mail receiver, one per webhook receiver.
// Sent counts newly accepted deliveries; Skipped counts earlier acknowledgements.
// Total-Sent-Skipped is the number not delivered by this invocation. Receivers
// is the original configured sink count, not the delivery denominator.
type ReportDelivery struct {
	Sent, Skipped, Total, Receivers int
}

type reportDestination struct {
	ReportTarget
	to string // one parsed mail address, empty for a webhook
}

type reportReceiver struct {
	sink    Sink
	targets []reportDestination
	sent    int
	skipped int
	failed  int
	errs    []error
}

func reportKey(s Sink, destination string) string {
	b, _ := json.Marshal([]string{s.ID, s.Format, destination})
	h := sha256.Sum256(b)
	return "v1:" + hex.EncodeToString(h[:])
}

func reportReceivers(s Settings) ([]reportReceiver, error) {
	out := make([]reportReceiver, 0, len(s.Sinks))
	for _, k := range s.Sinks {
		r := reportReceiver{sink: k}
		if k.Format != "email" {
			r.targets = []reportDestination{{ReportTarget: ReportTarget{Key: reportKey(k, k.URL), SinkID: k.ID}}}
		} else {
			list, err := recipients(k.To)
			if err != nil {
				return nil, err
			}
			seen := map[string]bool{}
			for _, a := range list {
				// Display names do not identify a mailbox. Preserve the parsed
				// address (including local-part case), and collapse duplicates.
				if seen[a.Address] {
					continue
				}
				seen[a.Address] = true
				r.targets = append(r.targets, reportDestination{
					ReportTarget: ReportTarget{Key: reportKey(k, a.Address), SinkID: k.ID}, to: a.String(),
				})
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// ReportTargets lists current acknowledgement identities without sending.
func (n *Notifier) ReportTargets() ([]ReportTarget, error) {
	n.mu.Lock()
	s := n.settings.Clone()
	n.mu.Unlock()
	receivers, err := reportReceivers(s)
	if err != nil {
		return nil, err
	}
	out := []ReportTarget{}
	for _, r := range receivers {
		for _, d := range r.targets {
			out = append(out, d.ReportTarget)
		}
	}
	return out, nil
}

// ReportToTargets is the precise report-delivery contract. A nil skip sends
// every destination. A non-nil acknowledge is called immediately after SMTP
// DATA / webhook acceptance, before another destination is attempted. If it
// fails, delivery stops and the caller must retain the in-memory acknowledgement
// and retry persisting it before sending again. SMTP acceptance and local disk
// persistence cannot form one atomic transaction: a process crash between them
// (or a lost SMTP DATA reply) can still duplicate a delivery.
//
// ReportTo retains its old sink-ID contract for callers that do not keep
// per-destination state; the scheduler and the manual report API use this method.
func (n *Notifier) ReportToTargets(ctx context.Context, title, markdown string, fields map[string]string,
	skip func(ReportTarget) bool, acknowledge func(ReportTarget) error) (out ReportDelivery, err error) {
	n.mu.Lock()
	s := n.settings.Clone()
	n.mu.Unlock()
	return n.deliverTargets(ctx, s, Alert{Key: "report", Severity: "info", Title: title, Message: markdown, Fields: fields}, skip, acknowledge, nil, nil)
}

// deliverTargets is shared by reports, manual tests and the bounded alert queue.
// before can durably record an attempt (and stop on opt-out or a disk failure).
func (n *Notifier) deliverTargets(ctx context.Context, s Settings, a Alert,
	skip func(ReportTarget) bool, acknowledge func(ReportTarget) error, before func(ReportTarget) error,
	rejected func(ReportTarget, error) error) (out ReportDelivery, err error) {
	receivers, err := reportReceivers(s)
	if err != nil {
		return out, err
	}
	out.Receivers = len(receivers)
	for _, r := range receivers {
		out.Total += len(r.targets)
	}
	if out.Total == 0 {
		return out, errors.New("no receiver configured")
	}
	if a.Time.IsZero() {
		a.Version, a.Time, a.Source = 1, n.now().UTC(), n.source
	}
	n.mu.Lock()
	if a.Instance == "" {
		a.Instance = n.instance
	}
	if a.Link == "" && a.Key == "report" {
		a.Link = n.linkerLocked().tabURL("overview")
	}
	n.mu.Unlock()
	defer func() { n.recordReportDeliveries(s.SMTP, receivers) }()
	var failures []error
	for i := range receivers {
		r := &receivers[i]
		name := r.sink.Name
		if name == "" {
			name = "receiver " + r.sink.ID
		}
		for _, d := range r.targets {
			if skip != nil && skip(d.ReportTarget) {
				out.Skipped++
				r.skipped++
				continue
			}
			if err := ctx.Err(); err != nil {
				return out, errors.Join(append(failures, err)...)
			}
			if before != nil {
				if err := before(d.ReportTarget); err != nil {
					return out, errors.Join(append(failures, err)...)
				}
			}
			var deliveryErr error
			if r.sink.Format == "email" {
				deliveryErr = sendMail(ctx, s.SMTP, d.to, a, n.mailRoots)
			} else {
				deliveryErr = n.post(ctx, r.sink, a)
			}
			if deliveryErr != nil {
				r.failed++
				label := name
				if d.to != "" {
					label += " (" + d.to + ")"
				}
				e := fmt.Errorf("%s: %w", label, deliveryErr)
				r.errs = append(r.errs, e)
				failures = append(failures, e)
				if rejected != nil {
					if err := rejected(d.ReportTarget, deliveryErr); err != nil {
						return out, errors.Join(append(failures, err)...)
					}
				}
				continue
			}
			r.sent++
			out.Sent++
			if acknowledge != nil {
				if err := acknowledge(d.ReportTarget); err != nil {
					return out, errors.Join(append(failures, fmt.Errorf("report accepted by %s but acknowledgement not saved: %w", name, err))...)
				}
			}
		}
	}
	return out, errors.Join(failures...)
}

func (n *Notifier) recordReportDeliveries(server SMTP, receivers []reportReceiver) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, r := range receivers {
		if r.sent+r.failed == 0 {
			continue // skipped destinations do not clear a previous failure
		}
		n.stats.Sent += uint64(r.sent)
		n.stats.Failed += uint64(r.failed)
		if r.sent > 0 {
			n.stats.LastSentAt = n.now()
		}
		k := r.sink
		current := slices.ContainsFunc(n.settings.Sinks, func(x Sink) bool {
			return x.ID == k.ID && x.Format == k.Format && x.URL == k.URL && x.Token == k.Token && x.To == k.To
		}) && (k.Format != "email" || n.settings.SMTP == server)
		if !current {
			continue // settings changed during delivery: no stale receiver status
		}
		if len(r.errs) == 0 {
			// Cancellation or a journal failure may stop between addresses.
			// Success at A must not clear B's previous failure without trying B.
			if r.sent+r.skipped == len(r.targets) {
				delete(n.failing, k.ID)
			}
		} else {
			if n.failing == nil {
				n.failing = map[string]string{}
			}
			n.failing[k.ID] = errors.Join(r.errs...).Error()
		}
	}
	n.stats.LastError = n.lastFailure()
}
