package service

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

type reviewTransport func(*http.Request) (*http.Response, error)

func (f reviewTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestShieldIODoesNotHoldPolicyLock(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC).Unix())
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }, Community: &community.OperatorSettings{BrokerURL: "https://broker.invalid/v1/proposals", Clock: func() time.Time { return time.Unix(clock.Load(), 0).In(time.UTC) }}, CommunityTransport: reviewTransport(func(r *http.Request) (*http.Response, error) {
		close(entered)
		select {
		case <-release:
		case <-r.Context().Done():
		}
		return &http.Response{StatusCode: 503, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})})
	setMode(t, s, config.ModeReport, func(c *config.Config) {
		c.Hosts["photos.example"] = config.HostOverride{Mode: config.ModeInherit, Profiles: []config.AppliedProfile{{ID: "immich", Version: 2}}}
		c.Exceptions = []config.Exception{{ID: "one", Host: "photos.example", Method: "POST", Path: "/api/auth/validateToken", RuleID: 920180, CreatedAt: s.Now(), NoExpiry: true, Reason: "Synthetic lock test"}}
	})
	if err := s.runShield(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	clock.Store(s.CommunityControl().Status().Entries[0].Next)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sendDone := make(chan error, 1)
	go func() { sendDone <- s.runShield(ctx, true) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("transport not entered")
	}
	// Barrier, not timing of a fast mock: the receiver remains blocked throughout.
	saveDone := make(chan error, 1)
	go func() {
		_, err := s.Apply(func(c *config.Config) error { c.Exceptions[0].Path = "/api/edited"; return nil })
		saveDone <- err
	}()
	select {
	case err := <-saveDone:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(time.Second):
		t.Error("config save waited for network")
	}
	chooseDone := make(chan error, 1)
	go func() { chooseDone <- s.ChooseShield("one", community.ShieldChoice{Excluded: true}) }()
	select {
	case err := <-chooseDone:
		if err != nil {
			t.Error("choice failed during send", err)
		}
	case <-time.After(time.Second):
		t.Error("choice waited for network")
	}
	statusDone := make(chan struct{})
	go func() { s.ShieldStatus(); close(statusDone) }()
	select {
	case <-statusDone:
	case <-time.After(time.Second):
		t.Error("status waited for network")
	}
	cancel()
	select {
	case <-sendDone:
	case <-time.After(time.Second):
		t.Error("sender did not cancel")
	}
}
func TestInspectionNeverNeedsPolicyLock(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeReport)
	s.applyMu.Lock()
	done := make(chan int, 1)
	go func() { done <- callInspect(t, s, payload("GET", "/health", "")).code }()
	select {
	case code := <-done:
		s.applyMu.Unlock()
		if code != 200 {
			t.Fatal(code)
		}
	case <-time.After(time.Second):
		s.applyMu.Unlock()
		<-done
		t.Fatal("inspection waited on applyMu")
	}
}
func TestExampleHasNoRuntimePanic(t *testing.T) {
	b, err := os.ReadFile("community_example.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "panic(") {
		t.Fatal("status example still panics instead of returning an error")
	}
}
