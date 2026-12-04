package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/testutil/smtpfixture"
)

func retrySettings(port int) alerts.Settings {
	s := alerts.Defaults()
	s.SMTP = alerts.SMTP{Host: "127.0.0.1", Port: port, Security: "none", From: "waf@example.com"}
	s.Sinks = []alerts.Sink{{ID: "mail", Name: "Ops", Format: "email", To: "a@example.com, b@example.com"}}
	return s
}
func retryReport() report {
	return report{Kind: "weekly", Title: "Synthetic weekly report", From: time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)}
}
func readRetryState(t *testing.T, path string) reportState {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var st reportState
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	return st
}
func assertMailCounts(t *testing.T, s *smtpfixture.Server, addr string, attempts, delivered int) {
	t.Helper()
	a, d := s.Counts(addr)
	if a != attempts || d != delivered {
		t.Fatalf("%s attempts/delivered=%d/%d want %d/%d", addr, a, d, attempts, delivered)
	}
}

func TestScheduledReportRecipientRetrySurvivesRestartAndEdits(t *testing.T) {
	smtp := smtpfixture.New(t, map[string][]int{"b@example.com": {450}})
	var firstURL, secondURL atomic.Int32
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/first" {
			firstURL.Add(1)
		} else {
			secondURL.Add(1)
		}
	}))
	defer web.Close()
	s := retrySettings(smtp.Port())
	s.Sinks = append(s.Sinks, alerts.Sink{ID: "hook", Format: "json", URL: web.URL + "/first", Token: "synthetic"})
	n := alerts.New("test", nil)
	n.Apply(s)
	path := filepath.Join(t.TempDir(), "report-state.json")
	st := reportState{}
	rep := retryReport()
	out, err := sendScheduledReport(context.Background(), n, &st, path, rep)
	if err == nil || !strings.Contains(err.Error(), "450") || out.Sent != 2 || out.Total != 3 {
		t.Fatal(out, err)
	}
	assertMailCounts(t, smtp, "a@example.com", 1, 1)
	assertMailCounts(t, smtp, "b@example.com", 1, 0)
	if firstURL.Load() != 1 {
		t.Fatal("webhook missing")
	}
	st = readRetryState(t, path)
	if st.Version != 1 || len(st.Delivered) != 2 || len(st.Sent) != 0 {
		t.Fatalf("not precisely persisted: %+v", st)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("state file permissions", fi, err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "example.com") || strings.Contains(string(raw), web.URL) || strings.Contains(string(raw), "synthetic") {
		t.Fatal("journal contains destination/credential data")
	}
	// A new notifier and a decoded state, not reuse of in-memory acknowledgements.
	n = alerts.New("restarted", nil)
	n.Apply(s)
	out, err = sendScheduledReport(context.Background(), n, &st, path, rep)
	if err != nil || out.Sent != 1 || out.Skipped != 2 || out.Total != 3 {
		t.Fatal(out, err)
	}
	assertMailCounts(t, smtp, "a@example.com", 1, 1)
	assertMailCounts(t, smtp, "b@example.com", 2, 1)
	if firstURL.Load() != 1 {
		t.Fatal("restart duplicated webhook")
	}
	st = readRetryState(t, path)
	out, err = sendScheduledReport(context.Background(), n, &st, path, rep)
	if err != nil || out.Sent != 0 || out.Skipped != 3 {
		t.Fatal("completed report repeated", out, err)
	}
	// Reorder/rename existing addresses and add a third: only the third gets mail.
	s.Sinks[0].To = "B renamed <b@example.com>, a@example.com, c@example.com, a@example.com"
	s.Sinks[0].Name = "Ops renamed"
	s.Sinks[1].Token = "replacement-synthetic-token"
	n.Apply(s)
	out, err = sendScheduledReport(context.Background(), n, &st, path, rep)
	if err != nil || out.Sent != 1 || out.Total != 4 || out.Skipped != 3 {
		t.Fatal("edit retry", out, err)
	}
	assertMailCounts(t, smtp, "a@example.com", 1, 1)
	assertMailCounts(t, smtp, "b@example.com", 2, 1)
	assertMailCounts(t, smtp, "c@example.com", 1, 1)
	// A changed webhook destination with the SAME configured sink ID is new.
	s.Sinks[1].URL = web.URL + "/second"
	n.Apply(s)
	out, err = sendScheduledReport(context.Background(), n, &st, path, rep)
	if err != nil || out.Sent != 1 || out.Skipped != 3 || firstURL.Load() != 1 || secondURL.Load() != 1 {
		t.Fatal("webhook edit", out, err)
	}
	// A temporary removal and re-add during this period must not forget acceptance.
	s.Sinks[0].To = "b@example.com, c@example.com"
	n.Apply(s)
	if _, err := sendScheduledReport(context.Background(), n, &st, path, rep); err != nil {
		t.Fatal(err)
	}
	s.Sinks[0].To = "a@example.com, b@example.com, c@example.com"
	n.Apply(s)
	st = readRetryState(t, path)
	out, err = sendScheduledReport(context.Background(), n, &st, path, rep)
	if err != nil || out.Sent != 0 || out.Skipped != 4 {
		t.Fatal("re-added accepted address repeated", out, err)
	}
	assertMailCounts(t, smtp, "a@example.com", 1, 1)
	// The next reporting period is independent; delivery is not suppressed forever.
	rep.From, rep.To = rep.From.AddDate(0, 0, 7), rep.To.AddDate(0, 0, 7)
	out, err = sendScheduledReport(context.Background(), n, &st, path, rep)
	if err != nil || out.Sent != 4 || out.Skipped != 0 {
		t.Fatal("next period", out, err)
	}
	assertMailCounts(t, smtp, "a@example.com", 2, 2)
	assertMailCounts(t, smtp, "b@example.com", 3, 2)
	t.Log("Restart + receiver edits: A once and B after 450->250 in first period; existing webhook once; new address/URL only; next period independent")
}

func TestReportStateAcknowledgesBeforeNextRecipientAndPausesOnDiskFailure(t *testing.T) {
	smtp := smtpfixture.New(t, nil)
	s := retrySettings(smtp.Port())
	n := alerts.New("test", nil)
	n.Apply(s)
	path := filepath.Join(t.TempDir(), "report-state.json")
	st := reportState{}
	rep := retryReport()
	if err := st.prepare(path, n); err != nil {
		t.Fatal(err)
	}
	injected := make(chan error, 1)
	smtp.OnData(func() {
		if err := os.Remove(path); err != nil {
			injected <- err
			return
		}
		injected <- os.Mkdir(path, 0700) // blocks the journal's atomic rename after A
	})
	out, err := sendScheduledReport(context.Background(), n, &st, path, rep)
	if e := <-injected; e != nil {
		t.Fatal(e)
	}
	if err == nil || !strings.Contains(err.Error(), "acknowledgement not saved") || out.Sent != 1 || !st.dirty {
		t.Fatal(out, err, st.dirty)
	}
	assertMailCounts(t, smtp, "a@example.com", 1, 1)
	assertMailCounts(t, smtp, "b@example.com", 0, 0)
	if _, err := sendScheduledReport(context.Background(), n, &st, path, rep); err == nil {
		t.Fatal("sent while journal still unwritable")
	}
	assertMailCounts(t, smtp, "a@example.com", 1, 1)
	assertMailCounts(t, smtp, "b@example.com", 0, 0)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// The accepted A is written before B is attempted. The SMTP callback can
	// read that persisted receipt while B is still in its DATA exchange.
	durable := make(chan int, 1)
	smtp.OnData(func() {
		b, e := os.ReadFile(path)
		var disk reportState
		if e == nil {
			e = json.Unmarshal(b, &disk)
		}
		if e != nil {
			durable <- -1
		} else {
			durable <- len(disk.Delivered)
		}
	})
	out, err = sendScheduledReport(context.Background(), n, &st, path, rep)
	if err != nil || out.Sent != 1 || out.Skipped != 1 || <-durable != 1 {
		t.Fatal("receipt ordering", out, err)
	}
	assertMailCounts(t, smtp, "a@example.com", 1, 1)
	assertMailCounts(t, smtp, "b@example.com", 1, 1)
	if len(readRetryState(t, path).Delivered) != 2 {
		t.Fatal("second receipt not persisted")
	}
}

func TestReportStateMigratesLegacyReceiptsWithoutSuppressingNewAddresses(t *testing.T) {
	for _, global := range []bool{false, true} {
		t.Run(map[bool]string{false: "sink-id", true: "global"}[global], func(t *testing.T) {
			smtp := smtpfixture.New(t, nil)
			s := retrySettings(smtp.Port())
			n := alerts.New("test", nil)
			n.Apply(s)
			path := filepath.Join(t.TempDir(), "report-state.json")
			rep := retryReport()
			st := reportState{Sent: map[string]time.Time{"weekly/mail": rep.From}}
			if global {
				st.Sent = nil
				st.Weekly = rep.From
			}
			if err := st.prepare(path, n); err != nil {
				t.Fatal(err)
			}
			st = readRetryState(t, path)
			out, err := sendScheduledReport(context.Background(), n, &st, path, rep)
			if err != nil || out.Sent != 0 || out.Skipped != 2 {
				t.Fatal("legacy receipts repeated", out, err)
			}
			s.Sinks[0].To = "a@example.com, c@example.com"
			n.Apply(s)
			out, err = sendScheduledReport(context.Background(), n, &st, path, rep)
			if err != nil || out.Sent != 1 || out.Skipped != 1 {
				t.Fatal("legacy receipt suppressed edited receiver", out, err)
			}
			assertMailCounts(t, smtp, "a@example.com", 0, 0)
			assertMailCounts(t, smtp, "c@example.com", 1, 1)
		})
	}
}

func TestReportStateRefusesUnknownVersionAndUnwritableInitialJournal(t *testing.T) {
	smtp := smtpfixture.New(t, nil)
	n := alerts.New("test", nil)
	n.Apply(retrySettings(smtp.Port()))
	st := reportState{Version: 99}
	rep := retryReport()
	path := filepath.Join(t.TempDir(), "state.json")
	if _, err := sendScheduledReport(context.Background(), n, &st, path, rep); err == nil {
		t.Fatal("unknown state version accepted")
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	st = reportState{}
	if _, err := sendScheduledReport(context.Background(), n, &st, path, rep); err == nil {
		t.Fatal("sent without initial journal")
	}
	assertMailCounts(t, smtp, "a@example.com", 0, 0)
}

func TestManualReportCountsAddressesAndKeepsPartialError(t *testing.T) {
	smtp := smtpfixture.New(t, map[string][]int{"b@example.com": {450}})
	s, h := setup(t)
	if _, err := s.Apply(func(c *config.Config) error { c.Alerts = retrySettings(smtp.Port()); return nil }); err != nil {
		t.Fatal(err)
	}
	w := call(h, "POST", "/ui/api/report/send", `{"period":"7d"}`, "tok", "tok")
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	var got struct {
		Sent, Total, Receivers int
		CountUnit              string `json:"count_unit"`
		Error                  string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Sent != 1 || got.Total != 2 || got.Receivers != 1 || got.CountUnit != "address_or_webhook" || !strings.Contains(got.Error, "450") || !strings.Contains(got.Error, "b@example.com") {
		t.Fatalf("partial delivery contract: %+v", got)
	}
	t.Logf("manual API: sent=%d total=%d receivers=%d count_unit=%s; partial SMTP error present", got.Sent, got.Total, got.Receivers, got.CountUnit)
}
