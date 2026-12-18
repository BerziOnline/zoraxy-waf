package admin

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/profiles"
	"zoraxy-waf-plugin/internal/service"
)

// Invoked only by the local browser journey, never compiled into the plugin.
// The service, config persistence, Coraza engine, UI and admin handlers are real.
func TestCommunityBrowserFixture(t *testing.T) {
	addressFile := os.Getenv("WAF_COMMUNITY_FIXTURE_ADDRESS")
	if addressFile == "" {
		t.Log("browser fixture is exercised by the separate browser gate")
		return
	}
	upstream := os.Getenv("WAF_COMMUNITY_FIXTURE_BROKER")
	u, err := url.Parse(upstream)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" {
		t.Fatal("loopback fixture broker required")
	}
	tlsBroker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequestWithContext(r.Context(), r.Method, upstream+r.URL.Path, r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			http.Error(w, "fixture broker failed", 503)
			return
		}
		defer res.Body.Close()
		for k, v := range res.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(res.StatusCode)
		io.Copy(w, res.Body)
	}))
	defer tlsBroker.Close()
	dir := t.TempDir()
	c := config.Default()
	c.Learning.ActivatedAt = time.Now().UTC()
	// The fixture host runs the bundled Mattermost profile, so the catalogue
	// update in the journey must move past it (a v3 base would be a rollback).
	bundledMM, _ := profiles.Get("mattermost")
	c.Hosts["chat.example"] = config.HostOverride{Mode: config.ModeReport, Profiles: []config.AppliedProfile{{ID: "mattermost", Version: bundledMM.Version, ExceptionIDs: []string{"old-profile"}}}}
	c.Hosts["other.example"] = config.HostOverride{Mode: config.ModeReport, Profiles: []config.AppliedProfile{{ID: "new-service", Version: 1}}}
	c.Exceptions = []config.Exception{{ID: "other", Host: "other.example", RuleID: 942151, Method: "POST", Path: "/api/v4/posts", Argument: "json.message", Source: "profile:mattermost@3", Reason: "Other host exception must remain unchanged", CreatedAt: time.Now().UTC(), NoExpiry: true}}
	c.Exceptions = append(c.Exceptions, config.Exception{ID: "old-profile", RuleID: 933210, Host: "chat.example", Method: "POST", Path: "/api/v4/posts", Argument: "json.message", Reason: "Previous profile exception stays until explicit update", Source: "profile:mattermost@" + strconv.Itoa(bundledMM.Version), CreatedAt: time.Now().UTC(), NoExpiry: true})
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	var clock atomic.Int64
	clock.Store(time.Now().Unix())
	s, err := service.New(service.Options{DataDir: dir, MaintenanceEvery: -1, Community: &community.OperatorSettings{Clock: func() time.Time { return time.Unix(clock.Load(), 0).In(time.Local) }, BrokerURL: tlsBroker.URL + "/v1/proposals", CatalogueURL: tlsBroker.URL + "/catalogue", Keys: map[string]string{"fixture-key": os.Getenv("WAF_COMMUNITY_FIXTURE_PUBLIC_KEY")}, MinimumListVersion: 1}, CommunityTransport: tlsBroker.Client().Transport})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Synthetic login-bearing finding: the browser must explicitly save its
	// proposed exception before it can construct a community preview.
	s.Learning().Record("chat.example", events.Event{ID: "fixture-finding", Time: time.Now().UTC(), Host: "chat.example", Method: "POST", Path: "/api/v4/posts", ClientIP: "192.0.2.10", Matches: []engine.Match{{RuleID: 942151, Message: "Synthetic SQL-like message", Targets: []string{"ARGS:json.message"}}}}, true)
	s.Learning().Record("chat.example", events.Event{ID: "focalboard", Time: time.Now().UTC(), Host: "chat.example", Method: "POST", Path: "/plugins/focalboard/api/v2/boards/123/blocks", ClientIP: "192.0.2.10", Matches: []engine.Match{{RuleID: 932370, Message: "Synthetic title finding", Targets: []string{"ARGS:json.0.title"}}}}, true)
	handler := Handler(s)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fixture/backlog" {
			_, err := s.Apply(func(c *config.Config) error {
				for i := 0; i < 35; i++ {
					c.Exceptions = append(c.Exceptions, config.Exception{ID: "backlog-" + strconv.Itoa(i), Host: "chat.example", RuleID: 942151, Method: "POST", Path: "/api/backlog/item-" + strconv.Itoa(i), Argument: "json.message", CreatedAt: time.Now(), NoExpiry: true, Reason: "Synthetic backlog fixture"})
				}
				return nil
			})
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			service.JSON(w, map[string]int{"added": 35})
			return
		}
		if r.URL.Path == "/fixture/clock" {
			at, err := strconv.ParseInt(r.URL.Query().Get("at"), 10, 64)
			if err != nil {
				http.Error(w, "clock", 400)
				return
			}
			clock.Store(at)
			service.JSON(w, map[string]int64{"at": at})
			return
		}
		if r.URL.Path == "/wrapper" {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<!doctype html><html><head><meta name="viewport" content="width=device-width, initial-scale=1"></head><body style="margin:0"><iframe id="plugin" sandbox="allow-scripts allow-same-origin" src="/ui/" style="width:100%;height:100vh;border:0"></iframe></body></html>`)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/ui/") {
			r.Header.Set("X-Zoraxy-Csrf", "fixture-csrf")
			handler.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	b, _ := json.Marshal(map[string]string{"url": server.URL})
	if err := os.WriteFile(addressFile, b, 0600); err != nil {
		t.Fatal(err)
	}
	fmtCtx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	select {
	case <-fmtCtx.Done():
	case <-time.After(240 * time.Second):
		t.Fatal("browser fixture timed out")
	}
}
