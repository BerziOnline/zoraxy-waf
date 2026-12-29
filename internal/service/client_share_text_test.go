package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/admission"
	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

// One browser that asks for many images while the WAF is short of CPU is
// refused for its share of the queue. That is not the host's "if inspection
// fails" setting: the notice and the event must not claim it is.
func TestClientShareSaysWhyItWasRefused(t *testing.T) {
	for _, mode := range []string{config.ModeBlock, config.ModeLearn} {
		t.Run(mode, func(t *testing.T) {
			got := make(chan alerts.Alert, 4)
			receiver := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				var a alerts.Alert
				if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
					t.Error(err)
				}
				got <- a
			}))
			defer receiver.Close()
			s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
			setMode(t, s, mode, func(c *config.Config) {
				c.MaxConcurrent, c.BodyTimeoutMS, c.FailClosed = 1, 250, false
				c.Alerts.Enabled, c.Alerts.EngineHealth, c.Alerts.BurstCount, c.Alerts.LearningLimitAlerts = true, false, 0, true
				c.Alerts.Sinks = []alerts.Sink{{ID: "local", Format: "json", URL: receiver.URL}}
			})
			hold, o := s.qos.Acquire(context.Background(), admission.Light, admission.Identity{Effective: "203.0.113.10"}, 0, admission.Metadata{})
			if o != admission.Started {
				t.Fatal(o)
			}
			defer hold.Release()
			code, h := callSniff(t, s, payload("GET", "/photos/1/thumbnail", ""))
			outcome := "Rejected (HTTP 429); nothing reached the app."
			if mode == config.ModeBlock {
				if code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "429" {
					t.Fatal(code, h)
				}
			} else {
				outcome = "Passed unchecked (learning/report mode)."
				if code == wire.SniffDeny {
					t.Fatal(code, h)
				}
			}
			s.AlertTick()
			if len(got) != 1 {
				t.Fatalf("%d notices, want 1", len(got))
			}
			a := <-got
			list := s.Events().List(events.Filter{})
			if len(list) != 1 || list[0].InspectionLimit != "client_share" {
				t.Fatalf("%+v", list)
			}
			for where, text := range map[string]string{"notice": a.Message, "event": list[0].LimitExplanation()} {
				for _, want := range []string{"WAF busy: one client had the most requests open", "Not checked after 0.", outcome, "scrolling fast through many images", "give the WAF more CPU"} {
					if !strings.Contains(text, want) {
						t.Errorf("%s lacks %q:\n%s", where, want, text)
					}
				}
				for _, wrong := range []string{"when the WAF fails", "too many requests were already waiting", "outcome unknown"} {
					if strings.Contains(text, wrong) {
						t.Errorf("%s claims %q:\n%s", where, wrong, text)
					}
				}
			}
		})
	}
}
