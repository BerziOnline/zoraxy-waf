package alerts

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/testutil/smtpfixture"
)

func TestAlertRetryPartialEngine(t *testing.T) {
	srv := smtpfixture.New(t, map[string][]int{"b@example.com": {450}})
	clock := time.Date(2026, 11, 14, 8, 0, 0, 0, time.UTC)
	n := New("test", func() time.Time { return clock })
	s := reportMailSettings(srv.Port())
	s.Enabled = true
	n.Apply(s)
	n.Tick(context.Background(), Probe{EngineOK: false})
	clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: false})
	assertAlertCounts(t, srv, 1, 1, 2, 1)
}

func TestAlertRetryPartialExpiryRestart(t *testing.T) {
	srv := smtpfixture.New(t, map[string][]int{"b@example.com": {450}})
	clock := time.Date(2026, 11, 14, 8, 0, 0, 0, time.UTC)
	state := filepath.Join(t.TempDir(), "alerts.json")
	s := reportMailSettings(srv.Port())
	s.Enabled = true
	p := Probe{EngineOK: true, Exceptions: map[string]Expiring{"x": {Label: "synthetic", ExpiresAt: clock.Add(48 * time.Hour)}}}
	n := New("test", func() time.Time { return clock })
	n.Remember(state)
	n.Apply(s)
	n.Tick(context.Background(), p)
	clock = clock.Add(time.Duration(s.CooldownMin) * time.Minute)
	n = New("test", func() time.Time { return clock })
	n.Remember(state)
	n.Apply(s)
	n.Tick(context.Background(), p)
	assertAlertCounts(t, srv, 1, 1, 2, 1)
}

func TestAlertManualReportReturnsPartial(t *testing.T) {
	srv := smtpfixture.New(t, map[string][]int{"b@example.com": {450}})
	n := New("test", nil)
	n.Apply(reportMailSettings(srv.Port()))
	if err := n.Report(context.Background(), "Manual", "synthetic", nil); err == nil {
		t.Fatal("partial receipt must not claim all delivered")
	}
}

func assertAlertCounts(t *testing.T, s *smtpfixture.Server, aa, ad, ba, bd int) {
	t.Helper()
	a, d := s.Counts("a@example.com")
	b, e := s.Counts("b@example.com")
	if a != aa || d != ad || b != ba || e != bd {
		t.Fatalf("A attempts/accepted=%d/%d B=%d/%d; want %d/%d %d/%d", a, d, b, e, aa, ad, ba, bd)
	}
}
