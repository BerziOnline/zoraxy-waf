package alerts

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"zoraxy-waf-plugin/internal/testutil/smtpfixture"
)

func reportMailSettings(port int) Settings {
	s := Defaults()
	s.SMTP = SMTP{Host: "127.0.0.1", Port: port, Security: "none", From: "waf@example.com"}
	s.Sinks = []Sink{{ID: "mail", Name: "Ops", Format: "email", To: "a@example.com, b@example.com"}}
	return s
}

func TestReportToTargetsRetriesOnlyThe450Recipient(t *testing.T) {
	srv := smtpfixture.New(t, map[string][]int{"b@example.com": {450}})
	n := New("test", nil)
	s := reportMailSettings(srv.Port())
	n.Apply(s)
	acked := map[string]bool{}
	skip := func(t ReportTarget) bool { return acked[t.Key] }
	ack := func(t ReportTarget) error {
		if t.SinkID != "mail" {
			return errors.New("sink ID changed")
		}
		acked[t.Key] = true
		return nil
	}
	first, err := n.ReportToTargets(context.Background(), "Report", "synthetic", nil, skip, ack)
	if err == nil || !strings.Contains(err.Error(), "450") || first.Sent != 1 || first.Total != 2 || first.Receivers != 1 || first.Skipped != 0 || len(acked) != 1 {
		t.Fatalf("first delivery: %+v acknowledgements=%d error=%v", first, len(acked), err)
	}
	if st := n.Stats(); st.Sent != 1 || st.Failed != 1 || !strings.Contains(st.LastError, "b@example.com") {
		t.Fatalf("partial status: %+v", st)
	}
	second, err := n.ReportToTargets(context.Background(), "Report", "synthetic", nil, skip, ack)
	if err != nil || second.Sent != 1 || second.Skipped != 1 || second.Total != 2 {
		t.Fatalf("retry: %+v %v", second, err)
	}
	for addr, want := range map[string][2]int{"a@example.com": {1, 1}, "b@example.com": {2, 1}} {
		a, d := srv.Counts(addr)
		if [2]int{a, d} != want {
			t.Fatalf("%s attempts/delivered=%d/%d want %v", addr, a, d, want)
		}
	}
	if st := n.Stats(); st.Sent != 2 || st.Failed != 1 || st.LastError != "" {
		t.Fatalf("recovered status: %+v", st)
	}
	t.Log("SMTP 450->250: A accepted exactly once; B accepted on retry; same sink ID retained")
}

func TestReportTargetIdentitiesFollowDestinationsNotCredentials(t *testing.T) {
	n := New("test", nil)
	s := reportMailSettings(25)
	s.Sinks[0].To = "Alice <a@example.com>, b@example.com, a@example.com"
	s.Sinks = append(s.Sinks, Sink{ID: "hook", Format: "json", URL: "https://example.invalid/hook/SYNTHETIC", Token: "test-token"})
	n.Apply(s)
	before, err := n.ReportTargets()
	if err != nil || len(before) != 3 {
		t.Fatal(before, err)
	}
	s.Sinks[0].To = "b@example.com, Renamed <a@example.com>"
	s.Sinks[0].Name = "Renamed"
	s.SMTP.Host, s.SMTP.Username, s.SMTP.Password = "mail.example.invalid", "synthetic-user", "synthetic-pass"
	s.Sinks[1].Token = "changed-test-token"
	n.Apply(s)
	after, err := n.ReportTargets()
	if err != nil {
		t.Fatal(err)
	}
	if before[0] != after[1] || before[1] != after[0] || before[2] != after[2] {
		t.Fatal("names/order/credential edits must keep delivered addresses", before, after)
	}
	s.Sinks[0].To = "a@example.com, c@example.com"
	s.Sinks[1].URL += "/new"
	n.Apply(s)
	changed, _ := n.ReportTargets()
	if changed[0] != before[0] || changed[1].Key == before[1].Key || changed[2].Key == before[2].Key {
		t.Fatal("destination edits must invalidate only changed targets")
	}
	for _, target := range changed {
		if strings.Contains(target.Key, "example") || strings.Contains(target.Key, "SYNTHETIC") {
			t.Fatal("target identity leaks its destination")
		}
	}
}

func TestReportToTargetsKeepsWebhookFormatsAndPerTargetSkip(t *testing.T) {
	var jsonCalls, textCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("webhook protocol changed")
		}
		buf, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		body := string(buf)
		if r.URL.Path == "/json" {
			jsonCalls.Add(1)
			if r.Header.Get("Authorization") != "Bearer synthetic" || !strings.Contains(body, `"key":"report"`) {
				t.Error("JSON contract changed", body)
			}
		} else {
			textCalls.Add(1)
			if r.Header.Get("Authorization") != "" || !strings.Contains(body, `"text":"#### test`) {
				t.Error("text contract changed", body)
			}
		}
	}))
	defer srv.Close()
	s := Defaults()
	s.Sinks = []Sink{{ID: "j", Format: "json", URL: srv.URL + "/json", Token: "synthetic"}, {ID: "t", Format: "text", URL: srv.URL + "/text"}}
	n := New("test", nil)
	n.Apply(s)
	acked := map[string]bool{}
	for i := 0; i < 2; i++ {
		out, err := n.ReportToTargets(context.Background(), "Report", "body", map[string]string{"test": "fixture"}, func(t ReportTarget) bool { return acked[t.Key] }, func(t ReportTarget) error { acked[t.Key] = true; return nil })
		if err != nil || out.Total != 2 || out.Sent != 2*(1-i) || out.Skipped != 2*i {
			t.Fatalf("attempt %d: %+v %v", i, out, err)
		}
	}
	if jsonCalls.Load() != 1 || textCalls.Load() != 1 {
		t.Fatal("webhook duplicated")
	}
}

func TestReportToTargetsStopsWhenAcknowledgementCannotPersist(t *testing.T) {
	srv := smtpfixture.New(t, nil)
	n := New("test", nil)
	n.Apply(reportMailSettings(srv.Port()))
	out, err := n.ReportToTargets(context.Background(), "Report", "body", nil, nil, func(ReportTarget) error { return errors.New("synthetic disk failure") })
	if err == nil || !strings.Contains(err.Error(), "acknowledgement not saved") || out.Sent != 1 || out.Total != 2 {
		t.Fatal(out, err)
	}
	if attempts, _ := srv.Counts("b@example.com"); attempts != 0 {
		t.Fatal("continued after failed persistence")
	}
}

func TestReportCancellationDoesNotClearAnUntriedRecipientFailure(t *testing.T) {
	srv := smtpfixture.New(t, map[string][]int{"b@example.com": {450}})
	n := New("test", nil)
	n.Apply(reportMailSettings(srv.Port()))
	if _, err := n.ReportToTargets(context.Background(), "First report", "body", nil, nil, nil); err == nil {
		t.Fatal("fixture: B must fail")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out, err := n.ReportToTargets(ctx, "Different manual report", "body", nil, nil, func(ReportTarget) error { cancel(); return nil })
	if !errors.Is(err, context.Canceled) || out.Sent != 1 || !strings.Contains(n.Stats().LastError, "b@example.com") {
		t.Fatal("success at A cleared untried B's failure", out, err, n.Stats())
	}
	if attempts, _ := srv.Counts("b@example.com"); attempts != 1 {
		t.Fatal("cancelled delivery attempted B")
	}
}

func TestReportToTargetsDoesNotPublishStaleReceiverErrors(t *testing.T) {
	srv := smtpfixture.New(t, map[string][]int{"b@example.com": {450}})
	n := New("test", nil)
	old := reportMailSettings(srv.Port())
	n.Apply(old)
	current := old.Clone()
	current.Sinks[0].To = "c@example.com"
	srv.OnData(func() { n.Apply(current) })
	out, err := n.ReportToTargets(context.Background(), "Report", "body", nil, nil, nil)
	if err == nil || out.Total != 2 || out.Sent != 1 {
		t.Fatal(out, err)
	}
	if n.Stats().LastError != "" {
		t.Fatal("an old destination's failure poisoned the edited receiver")
	}
	if attempts, _ := srv.Counts("c@example.com"); attempts != 0 {
		t.Fatal("delivery snapshot changed mid-call")
	}
}
