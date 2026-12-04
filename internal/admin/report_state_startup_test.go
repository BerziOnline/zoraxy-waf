package admin

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/testutil/smtpfixture"
)

func TestRunReportsBadStateStopsAndPublishesHealth(t *testing.T) {
	s, _ := setup(t)
	smtp := smtpfixture.New(t, nil)
	if _, err := s.Apply(func(c *config.Config) error {
		c.Alerts = retrySettings(smtp.Port())
		c.Alerts.Report.Weekly = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.DataDir(), "report-state.json")
	raw := []byte(`{"delivered":{"synthetic-secret@example.com":"private garbage"}}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	old := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(old)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	RunReports(ctx, s) // startup validation runs even before the first timer tick
	if !strings.Contains(output.String(), "receipt status unknown") || !strings.Contains(s.Alerts().Stats().LastError, "automatic reports paused") {
		t.Fatal("startup block not diagnostic", output.String(), s.Alerts().Stats())
	}
	if strings.Contains(output.String(), "synthetic-secret") || strings.Contains(output.String(), "private garbage") {
		t.Fatal("raw state leaked to generic log")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("RunReports overwrote corrupt state")
	}
	assertMailCounts(t, smtp, "a@example.com", 0, 0)
	// A manual transport success cannot clear the scheduler's journal warning.
	if err := s.Alerts().Test(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.Alerts().Stats().LastError, "reports paused") {
		t.Fatal("manual success hid broken scheduled state")
	}
}
