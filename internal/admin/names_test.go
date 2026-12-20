package admin

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/names"
	"zoraxy-waf-plugin/internal/service"
	"zoraxy-waf-plugin/internal/zoraxy"
)

type upstreamRoutes struct{}

func (upstreamRoutes) Routes(context.Context) ([]zoraxy.Route, []string, error) {
	return []zoraxy.Route{{Host: "chat.example", Tags: []string{"waf"}, Protected: true, Upstreams: []string{"chat-backend.home.arpa:8065"}},
		{Host: "files.example", Tags: []string{"waf"}, Protected: true, Upstreams: []string{"10.0.0.60:443"}}}, []string{"waf"}, nil
}

// Own-network clients carry their host name in the event list and its
// groups; a host shows the addresses Zoraxy forwards it to. The first read
// starts the lookups and never waits for them.
func TestListsNameOwnNetworkAddresses(t *testing.T) {
	dir := t.TempDir()
	hosts := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hosts, []byte("10.0.0.41 desk.example\n10.0.0.52 chat-backend.home.arpa\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hf, err := names.ReadHostsFile(hosts)
	if err != nil {
		t.Fatal(err)
	}
	c := config.Default()
	c.Learning.ActivatedAt = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	cache := names.New(hf)
	s, err := service.New(service.Options{DataDir: dir, SetGCPercent: func(v int) int { return 100 }, MaintenanceEvery: -1, Names: cache})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	s.SetRouteSource(upstreamRoutes{})
	h := Handler(s)
	now := time.Now()
	for _, ip := range []string{"10.0.0.41", "203.0.113.9"} {
		s.Events().Add(events.Event{ID: events.NewID(), Time: now, ClientIP: ip, Host: "chat.example", Method: "POST", Path: "/api/x", Action: events.ActionBlocked, Status: 403})
	}
	type row struct {
		ClientIP   string `json:"client_ip"`
		ClientName string `json:"client_name"`
	}
	read := func(path string) map[string]string {
		var rows []row
		if err := json.Unmarshal(call(h, "GET", path, "", "token", "").Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, r := range rows {
			out[r.ClientIP] = r.ClientName
		}
		return out
	}
	type hostRow struct {
		Host      string             `json:"host"`
		Upstreams []service.Upstream `json:"upstreams"`
	}
	upstream := func() map[string]service.Upstream {
		var body struct {
			Hosts []hostRow `json:"hosts"`
		}
		if err := json.Unmarshal(call(h, "GET", "/ui/api/hosts", "", "token", "").Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		out := map[string]service.Upstream{}
		for _, r := range body.Hosts {
			if len(r.Upstreams) > 0 {
				out[r.Host] = r.Upstreams[0]
			}
		}
		return out
	}
	read("/ui/api/events?action=blocked")
	upstream()
	cache.Wait()
	for _, path := range []string{"/ui/api/events?action=blocked", "/ui/api/event-groups?action=blocked,would_block"} {
		got := read(path)
		if got["10.0.0.41"] != "desk.example" || got["203.0.113.9"] != "" || len(got) != 2 {
			t.Errorf("%s: %v", path, got)
		}
	}
	up := upstream()
	if u := up["chat.example"]; u.Address != "chat-backend.home.arpa:8065" || len(u.IPs) != 1 || u.IPs[0] != "10.0.0.52" {
		t.Errorf("named upstream: %+v", u)
	}
	if u := up["files.example"]; u.Address != "10.0.0.60:443" || len(u.IPs) != 1 || u.IPs[0] != "10.0.0.60" {
		t.Errorf("address upstream: %+v", u)
	}
}
