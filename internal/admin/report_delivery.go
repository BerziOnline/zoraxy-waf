package admin

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"zoraxy-waf-plugin/internal/alerts"
)

const reportDeliveryVersion = 1

// prepare upgrades legacy sink-wide acknowledgements once, binding them to
// the destinations configured at upgrade time. Old files did not say which
// addresses accepted a partial delivery; honouring their receipts avoids
// repeating mail, but cannot recover a historically missed address. Subsequent
// additions/URL changes get new keys and are not suppressed by that old receipt.
// A failed write remains dirty in memory and must succeed before more delivery.
func (st *reportState) prepare(path string, n *alerts.Notifier) (err error) {
	defer func() { n.SetReportStateHealthy(err == nil) }()
	if st.loadBlocked {
		return errors.New(reportStateUnavailable)
	}
	if st.Version > reportDeliveryVersion || st.Version < 0 {
		return errors.New("unsupported report delivery state version")
	}
	if st.Version == 0 {
		targets, err := n.ReportTargets()
		if err != nil {
			return err
		}
		if st.Delivered == nil {
			st.Delivered = map[string]time.Time{}
		}
		for _, kind := range []string{"weekly", "monthly"} {
			all := st.Weekly
			if kind == "monthly" {
				all = st.Monthly
			}
			for _, target := range targets {
				at := st.Sent[kind+"/"+target.SinkID]
				if all.After(at) {
					at = all
				}
				key := kind + "/" + target.Key
				if at.After(st.Delivered[key]) {
					st.Delivered[key] = at
				}
			}
		}
		st.Version, st.Weekly, st.Monthly, st.Sent = reportDeliveryVersion, time.Time{}, time.Time{}, nil
		st.dirty = true
	}
	if st.dirty {
		if err := writeReportState(path, st); err != nil {
			return err
		}
		st.dirty = false
	}
	return nil
}

func (st *reportState) accepted(kind string, from time.Time, target alerts.ReportTarget) bool {
	return !st.Delivered[kind+"/"+target.Key].Before(from)
}

// sendScheduledReport is also the scheduler's deterministic test seam. Persist
// each destination immediately, not only when the last SMTP connection returns.
func sendScheduledReport(ctx context.Context, n *alerts.Notifier, st *reportState, path string, rep report) (alerts.ReportDelivery, error) {
	if err := st.prepare(path, n); err != nil {
		return alerts.ReportDelivery{}, err
	}
	return n.ReportToTargets(ctx, rep.Title, rep.markdown(), rep.fields(), func(target alerts.ReportTarget) bool {
		return st.accepted(rep.Kind, rep.From, target)
	}, func(target alerts.ReportTarget) error {
		if st.Delivered == nil {
			st.Delivered = map[string]time.Time{}
		}
		st.Delivered[rep.Kind+"/"+target.Key] = rep.From
		// Keep removed destinations during the retry period too: removing and
		// re-adding an address must not repeat its mail. Only old periods go.
		cutoff := rep.From.AddDate(0, -3, 0)
		for key, at := range st.Delivered {
			if at.Before(cutoff) {
				delete(st.Delivered, key)
			}
		}
		st.dirty = true
		return st.prepare(path, n)
	})
}

// writeReportState makes accepted deliveries durable across a restart. A
// process crash between remote acceptance and this commit remains inherently
// ambiguous; SMTP offers no transaction spanning the remote queue and this file.
func writeReportState(path string, st *reportState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".report-state-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
