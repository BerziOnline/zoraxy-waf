package alerts

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The warning time is 14 days on a fresh install; an expired exception
// alerts once, and both alerts say what happens after the date.
func TestExceptionExpiryAlerts(t *testing.T) {
	if d := Defaults(); d.ExceptionExpiryDays != 14 || d.ExpiryWarnDays() != 14 {
		t.Fatalf("default warning time must be 14 days: %d", d.ExceptionExpiryDays)
	}
	off := Defaults()
	off.ExceptionExpiryDays = 0
	if off.ExpiryWarnDays() != 14 {
		t.Fatal("with the alert off the dashboard still warns 14 days ahead")
	}
	rc := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(rc.handler))
	defer srv.Close()
	clock := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	n := New("waf", func() time.Time { return clock })
	s := Defaults()
	s.Enabled = true
	s.Sinks = []Sink{{ID: "a", Name: "json", Format: "json", URL: srv.URL}}
	n.Apply(s)
	ex := map[string]Expiring{
		"soon":  {Label: "rule 930120 on app.example /api/*", ExpiresAt: clock.Add(13 * 24 * time.Hour)},
		"later": {Label: "far", ExpiresAt: clock.Add(15 * 24 * time.Hour)},
		"gone":  {Label: "rule 942100 on shop.example /search", ExpiresAt: clock.Add(-2 * time.Hour)},
		"old":   {Label: "long ago", ExpiresAt: clock.Add(-30 * 24 * time.Hour)},
	}
	n.Tick(context.Background(), Probe{EngineOK: true, Exceptions: ex, KeepExpired: true})
	if rc.count() != 2 {
		t.Fatalf("one warning (13 days) and one expired alert, nothing for 15 days or a month ago: %d %v", rc.count(), rc.bodies)
	}
	all := strings.Join(rc.bodies, "\n")
	for _, want := range []string{`"exception":"soon"`, "expires in 13 days; it keeps applying afterwards and is marked for review.", `"title":"Exception expired"`, "has passed its expiry date and still applies", `"after_expiry":"keeps applying"`} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in %s", want, all)
		}
	}
	// Once per exception and date, also past the cooldown.
	clock = clock.Add(3 * time.Hour)
	n.Tick(context.Background(), Probe{EngineOK: true, Exceptions: ex, KeepExpired: true})
	if rc.count() != 2 {
		t.Fatalf("expired alert must not repeat: %d", rc.count())
	}
	// A restart of the plugin does not send them again; an extended exception warns before its new date.
	state := filepath.Join(t.TempDir(), "alerts-state.json")
	r1 := New("waf", func() time.Time { return clock })
	r1.Remember(state)
	r1.Apply(s)
	r1.Tick(context.Background(), Probe{EngineOK: true, Exceptions: ex, KeepExpired: true})
	if rc.count() != 4 {
		t.Fatalf("a notifier without state sends both once: %d", rc.count())
	}
	r2 := New("waf", func() time.Time { return clock })
	r2.Remember(state)
	r2.Apply(s)
	r2.Tick(context.Background(), Probe{EngineOK: true, Exceptions: ex, KeepExpired: true})
	if rc.count() != 4 {
		t.Fatalf("after a restart nothing is sent a second time: %d %v", rc.count(), rc.bodies[4:])
	}
	extended := map[string]Expiring{"soon": {Label: ex["soon"].Label, ExpiresAt: clock.Add(10 * 24 * time.Hour)}}
	r2.Tick(context.Background(), Probe{EngineOK: true, Exceptions: extended, KeepExpired: true})
	r3 := New("waf", func() time.Time { return clock })
	r3.Remember(state)
	r3.Apply(s)
	r3.Tick(context.Background(), Probe{EngineOK: true, Exceptions: extended, KeepExpired: true})
	if rc.count() != 5 {
		t.Fatalf("a changed date warns once, also across the next restart: %d", rc.count())
	}
	// A failed warning is retried after the cooldown, also across a restart.
	var unavailable atomic.Bool
	unavailable.Store(true)
	retryServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if unavailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		rc.handler(w, r)
	}))
	defer retryServer.Close()
	down := s
	down.Sinks = []Sink{{ID: "a", Name: "json", Format: "json", URL: retryServer.URL}}
	lost := map[string]Expiring{"lost": {Label: "rule 1 on x.example /", ExpiresAt: clock.Add(5 * 24 * time.Hour)}}
	state2 := filepath.Join(t.TempDir(), "alerts-state.json")
	f1 := New("waf", func() time.Time { return clock })
	f1.Remember(state2)
	f1.Apply(down)
	f1.Tick(context.Background(), Probe{EngineOK: true, Exceptions: lost})
	before := rc.count()
	unavailable.Store(false) // the same destination recovers
	f1.Apply(down)
	f1.Tick(context.Background(), Probe{EngineOK: true, Exceptions: lost})
	if rc.count() != before {
		t.Fatal("within the cooldown a failed warning is not hammered")
	}
	f2 := New("waf", func() time.Time { return clock })
	f2.Remember(state2)
	f2.Apply(down)
	f2.Tick(context.Background(), Probe{EngineOK: true, Exceptions: lost})
	if rc.count() != before {
		t.Fatal("restart must preserve retry cooldown")
	}
	clock = clock.Add(time.Duration(s.CooldownMin+1) * time.Minute)
	f2.Tick(context.Background(), Probe{EngineOK: true, Exceptions: lost})
	if rc.count() != before+1 {
		t.Fatalf("a warning that reached nobody must go out after a restart: %d", rc.count()-before)
	}
	clock = clock.Add(time.Duration(s.CooldownMin+1) * time.Minute)
	f1.Tick(context.Background(), Probe{EngineOK: true, Exceptions: lost})
	if rc.count() != before+2 {
		t.Fatalf("without a restart it is tried again after the cooldown: %d", rc.count()-before)
	}
	f1.Tick(context.Background(), Probe{EngineOK: true, Exceptions: lost})
	if rc.count() != before+2 {
		t.Fatal("once delivered it is not sent again")
	}
	// The other setting words it the other way.
	n2 := New("waf", func() time.Time { return clock })
	n2.Apply(s)
	rc.mu.Lock()
	rc.bodies = nil
	rc.mu.Unlock()
	n2.Tick(context.Background(), Probe{EngineOK: true, Exceptions: ex})
	all = strings.Join(rc.bodies, "\n")
	for _, want := range []string{"the rule applies again afterwards.", "has expired: the rule applies again.", `"after_expiry":"rule applies again"`} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in %s", want, all)
		}
	}
}
