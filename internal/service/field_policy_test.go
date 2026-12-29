package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

func fieldPayload(host, kind string, n int) wire.InspectPayload {
	var b strings.Builder
	if kind == "json" {
		b.WriteString(manyFields(n - 1))
	} else {
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte('&')
			}
			fmt.Fprintf(&b, "f%d=v", i)
		}
	}
	uri, body, method := "/api", b.String(), "POST"
	if kind == "url" {
		uri += "?" + body
		body = ""
		method = "GET"
	}
	p := payload(method, uri, body, withHost(host, "route.example"))
	if kind == "json" {
		p.Header["Content-Type"] = []string{"application/json"}
	}
	if body != "" {
		p.Header["Content-Length"] = []string{fmt.Sprint(len(body))}
	}
	return p
}

func TestFieldPolicyHostsTransportAndAlerts(t *testing.T) {
	var builds atomic.Int64
	ck := &clock{t: time.Date(2026, 11, 15, 8, 0, 0, 0, time.UTC)}
	s := newSvc(t, Options{Now: ck.Now, MaintenanceEvery: -1, Build: func(c config.Config) (engine.Engine, error) { builds.Add(1); return build(c) }})
	legacyLimitFixture(t, s)
	var mu sync.Mutex
	var notices []alerts.Alert
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a alerts.Alert
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
			t.Error(err)
		}
		mu.Lock()
		notices = append(notices, a)
		mu.Unlock()
	}))
	defer sink.Close()
	setMode(t, s, config.ModeBlock, func(c *config.Config) {
		c.MaxFields = 8
		c.FieldOverflow = config.FieldOverflowBlock
		c.Hosts["prefix.example"] = config.HostOverride{Mode: config.ModeInherit, FieldOverflow: config.FieldOverflowPrefix}
		c.Hosts["route.example"] = config.HostOverride{Mode: config.ModeInherit, MaxFields: 16}
		c.Hosts["block.example"] = config.HostOverride{Mode: config.ModeInherit}
		c.Hosts["learn.example"] = config.HostOverride{Mode: config.ModeLearn}
		c.Hosts["off.example"] = config.HostOverride{Mode: config.ModeOff}
		c.Alerts.Enabled = true
		c.Alerts.BurstCount = 0
		c.Alerts.ExceptionExpiryDays = 0
		c.Alerts.Sinks = []alerts.Sink{{ID: "test", Format: "json", URL: sink.URL}}
	})
	initialBuilds := builds.Load()
	for _, kind := range []string{"url", "form", "json"} {
		for _, host := range []string{"block.example", "prefix.example", "alias.example", "learn.example", "off.example"} {
			for _, n := range []int{7, 8, 9} {
				t.Run(fmt.Sprintf("%s/%s/%d", host, kind, n), func(t *testing.T) {
					p := fieldPayload(host, kind, n)
					code, h := callSniff(t, s, p)
					deny := host == "block.example" && n > 8
					if (code == wire.SniffDeny) != deny || deny && h.Get("X-Zoraxy-Deny-Status") != "400" {
						t.Fatalf("code=%d headers=%v", code, h)
					}
				})
			}
		}
	}
	if builds.Load() != initialBuilds {
		t.Fatal("engine rebuilt per request")
	}
	list := s.Events().List(events.Filter{})
	for _, ev := range list {
		if ev.FieldLimit != 8 || ev.InspectionLimit != "fields" || ev.Coverage != "partial" {
			t.Fatalf("field metadata: %+v", ev)
		}
	}
	if p := partialOf(t, s, "prefix.example"); p.Fields != 3 {
		t.Fatalf("prefix counter: %+v", p)
	}
	if p := partialOf(t, s, "learn.example"); p.Fields != 3 {
		t.Fatalf("learn counter: %+v", p)
	}
	if p := partialOf(t, s, "block.example"); p.Fields != 0 {
		t.Fatalf("blocked counted partial: %+v", p)
	}
	s.AlertTick()
	ck.Add(15 * time.Minute)
	s.AlertTick()
	mu.Lock()
	defer mu.Unlock()
	if len(notices) != 6 {
		t.Fatalf("first plus followup for three distinct severities: %+v", notices)
	}
	want := map[string]string{"block.example": "blocked", "prefix.example": "allowed_partial", "learn.example": "would_block"}
	counts := map[string]uint64{}
	for _, notice := range notices {
		if notice.LimitReport == nil {
			t.Fatal("missing limit report", notice)
		}
		for _, v := range notice.LimitReport.Rows {
			if v.Limit != 8 || v.Counted != 9 || v.Action != want[v.Host] || v.First.IsZero() || v.Last.Before(v.First) {
				t.Fatalf("notice: %+v", v)
			}
			counts[v.Host] += v.Count
		}
	}
	if len(counts) != 3 {
		t.Fatal(counts)
	}
	for host := range want {
		if counts[host] != 3 {
			t.Fatalf("exact host count %s: %d", host, counts[host])
		}
	}
}

func TestFieldPolicyScopedExceptionAndSibling(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeBlock, func(c *config.Config) {
		c.MaxFields = 8
		c.FieldOverflow = config.FieldOverflowBlock
		c.Exceptions = []config.Exception{{ID: "limit", RuleID: config.FieldLimitRuleBody, Host: "app.example", Method: "POST", Path: "/api", Reason: "bulk import", CreatedAt: s.Now(), NoExpiry: true}, {ID: "safe", AllRules: true, Host: "app.example", Method: "POST", Path: "/api", Argument: "json.safe", Reason: "secret field", CreatedAt: s.Now(), NoExpiry: true}}
	})
	for _, host := range []string{"app.example", "other.example"} {
		p := fieldPayload(host, "json", 9)
		code, _ := callSniff(t, s, p)
		if (code == wire.SniffDeny) != (host == "other.example") {
			t.Fatalf("scope %s: %d", host, code)
		}
	}
	p := fieldPayload("app.example", "json", 9)
	p.RequestURI = "/elsewhere"
	if code, _ := callSniff(t, s, p); code != wire.SniffDeny {
		t.Fatal("path exception leaked")
	}
	p = fieldPayload("app.example", "json", 9)
	p.Body = []byte(`{"safe":"1 UNION SELECT username,password FROM users","sibling":"<script>alert(1)</script>",` + manyFields(9)[1:])
	if code, h := callSniff(t, s, p); code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "403" {
		t.Fatalf("sibling bypass: %d %v", code, h)
	}
}

func resourceBody() string {
	var b strings.Builder
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, `{"%s%d":`, strings.Repeat("k", 200), i)
	}
	b.WriteString(manyFields(900))
	b.WriteString(strings.Repeat("}", 10))
	return b.String()
}
func TestFieldPolicyMemoryAndBodyExhaustion(t *testing.T) {
	clock := newClock()
	s := newSvc(t, Options{MaintenanceEvery: -1, InspectionNow: clock.Now})
	legacyLimitFixture(t, s)
	for _, closed := range []bool{false, true} {
		for _, mode := range []string{config.FieldOverflowBlock, config.FieldOverflowPrefix} {
			setMode(t, s, config.ModeBlock, func(c *config.Config) { c.FailClosed = closed; c.MaxFields = 1200; c.FieldOverflow = mode })
			p := payload("POST", "/api", resourceBody(), withCType("application/json"))
			code, h := callSniff(t, s, p)
			// Not a failure of the WAF: refused whatever the failure policy says.
			if code != wire.SniffDeny || h.Get("X-Zoraxy-Deny-Status") != "400" {
				t.Fatalf("memory policy closed=%v mode=%s: %d %v", closed, mode, code, h)
			}
			list := s.Events().List(events.Filter{Action: events.ActionBlocked})
			if len(list) == 0 || list[0].InspectionLimit != "json_memory" || list[0].Coverage != "partial" || list[0].Partial != events.PartialFields || list[0].FieldLimit != 1200 {
				t.Fatalf("lost memory coverage: %+v", list)
			}
		}
	}
	for _, reject := range []bool{false, true} {
		setMode(t, s, config.ModeBlock, func(c *config.Config) {
			c.FailClosed = false
			c.MaxBodyKB = 1
			c.RejectOversize = reject
			c.FieldOverflow = config.FieldOverflowPrefix
		})
		p := payload("POST", "/api", "a="+strings.Repeat("v", 3000))
		code, h := callSniff(t, s, p)
		if (code == wire.SniffDeny) != reject || reject && h.Get("X-Zoraxy-Deny-Status") != "413" {
			t.Fatalf("body policy: %d %v", code, h)
		}
		list := s.Events().List(events.Filter{Action: events.ActionOversize})
		if len(list) == 0 || list[0].InspectionLimit != "body" || list[0].Coverage != "partial" {
			t.Fatalf("body budget not visible: %+v", list)
		}
	}
}

type timedFieldEngine struct {
	fakeEngine
	attack bool
}

func (e *timedFieldEngine) Inspect(ctx context.Context, r *engine.Request, o engine.Options) (engine.Decision, error) {
	<-ctx.Done()
	if e.attack {
		return engine.Decision{Interrupted: true, Status: 403}, nil
	}
	return engine.Decision{}, ctx.Err()
}
func TestFieldPolicyTimeExhaustion(t *testing.T) {
	for _, closed := range []bool{false, true} {
		for _, mode := range []string{config.ModeBlock, config.ModeReport} {
			t.Run(fmt.Sprint(closed, mode), func(t *testing.T) {
				s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &timedFieldEngine{}, nil }})
				setMode(t, s, mode, func(c *config.Config) { c.FailClosed = closed; c.BodyTimeoutMS = 250 })
				code, _ := callSniff(t, s, fieldPayload("app.example", "json", 1))
				if (code == wire.SniffDeny) != (closed && mode == config.ModeBlock) {
					t.Fatal(code)
				}
				list := s.Events().List(events.Filter{})
				if len(list) != 1 || list[0].InspectionLimit != "time" || list[0].Coverage == "full" {
					t.Fatalf("deadline silently clean: %+v", list)
				}
			})
		}
	}
	// An already-detected attack must not be laundered through fail-open by time.
	s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return &timedFieldEngine{attack: true}, nil }})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.BodyTimeoutMS = 250 })
	if code, _ := callSniff(t, s, fieldPayload("app.example", "json", 1)); code != wire.SniffDeny {
		t.Fatal("late attack lost")
	}
}

func TestFieldPolicyRetiredSnapshotsBounded(t *testing.T) {
	var builds atomic.Int64
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { builds.Add(1); return &fakeEngine{}, nil }})
	old := s.acquire()
	if _, err := s.Apply(func(c *config.Config) error { c.MaxFields = 1200; return nil }); err != nil {
		s.release(old)
		t.Fatal(err)
	}
	n := builds.Load()
	rev := s.Current().Revision
	_, err := s.Apply(func(c *config.Config) error { c.MaxFields = 1500; return nil })
	if !errors.Is(err, ErrSnapshotBusy) || builds.Load() != n || s.Current().Revision != rev {
		s.release(old)
		t.Fatalf("unbounded snapshots: %v builds=%d", err, builds.Load())
	}
	s.release(old)
	if _, err := s.Apply(func(c *config.Config) error { c.MaxFields = 1500; return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestFieldPolicyMigrationDoesNotReject(t *testing.T) {
	if raceBuild {
		t.Skip("1000-field service deadline under race; engine boundary tests still run with race")
	}
	s := newSvc(t, Options{MaintenanceEvery: -1})
	legacyLimitFixture(t, s)
	setMode(t, s, config.ModeBlock)
	p := fieldPayload("app.example", "json", 1001)
	code, _ := callSniff(t, s, p)
	if code != wire.SniffSkip {
		t.Fatal("default added field rejection", code)
	}
	list := s.Events().List(events.Filter{})
	if len(list) != 1 || list[0].FieldOverflow != config.FieldOverflowPrefix || list[0].InspectionLimit != "fields" || list[0].Action != events.ActionOversize {
		t.Fatalf("migration not inspected prefix: %+v", list)
	}
}

func TestFieldPolicyCapacityExhaustionVisible(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.MaxConcurrent = 1; c.FailClosed = true })
	snap := s.acquire()
	defer s.release(snap)
	defer occupyQoS(t, s, true)()
	if code, _ := callSniff(t, s, fieldPayload("app.example", "json", 1)); code != wire.SniffDeny {
		t.Fatal(code)
	}
	list := s.Events().List(events.Filter{})
	if len(list) != 1 || list[0].InspectionLimit != "capacity" || list[0].FieldLimit != 1000 {
		t.Fatalf("capacity silent: %+v", list)
	}
}
