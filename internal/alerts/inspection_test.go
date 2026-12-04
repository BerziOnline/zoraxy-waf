package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestInspectionAlertCoalescingPrivacyAndBound(t *testing.T) {
	rc := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(rc.handler))
	defer srv.Close()
	now := time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)
	n := New("test", func() time.Time { return now })
	s := Defaults()
	s.Enabled = true
	s.BurstCount = 0
	s.EngineHealth = false
	s.ExceptionExpiryDays = 0
	s.Sinks = []Sink{{ID: "json", Format: "json", URL: srv.URL}, {ID: "text", Format: "text", URL: srv.URL}}
	n.Apply(s)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.RecordInspectionLimit("app.example", 4800, "prefix_notify", "allowed_partial", "fields")
		}()
	}
	wg.Wait()
	n.Tick(context.Background(), Probe{EngineOK: true})
	if rc.count() != 2 {
		t.Fatal(rc.count())
	}
	var a Alert
	if err := json.Unmarshal([]byte(rc.bodies[0]), &a); err != nil {
		t.Fatal(err)
	}
	if len(a.InspectionLimits) != 1 || a.InspectionLimits[0].Count != 50 || a.Fields["host"] != "app.example" || a.Fields["limit"] != "4800" || a.Fields["action"] != "allowed_partial" {
		t.Fatalf("payload: %+v", a)
	}
	for _, word := range []string{"app.example", "4800", "allowed_partial", "50 requests"} {
		if !strings.Contains(rc.bodies[1], word) {
			t.Fatal(rc.bodies[1])
		}
	}
	// Many distinct hosts cannot evade the global cooldown or grow memory.
	for i := 0; i < 1000; i++ {
		n.RecordInspectionLimit(fmt.Sprintf("h%d.example", i), 1000, "block_notify", "blocked", "fields")
	}
	if len(n.inspection) != maxInspectionKeys || n.inspectionDropped != 1000-maxInspectionKeys {
		t.Fatal(len(n.inspection), n.inspectionDropped)
	}
	n.Tick(context.Background(), Probe{EngineOK: true})
	if rc.count() != 2 {
		t.Fatal("cooldown bypass")
	}
	now = now.Add(time.Duration(s.CooldownMin) * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true})
	if rc.count() != 4 {
		t.Fatal("coalesced burst lost")
	}
	if err := json.Unmarshal([]byte(rc.bodies[2]), &a); err != nil || len(a.InspectionLimits) != maxInspectionKeys || a.Fields["coalesced_without_details"] != "936" {
		t.Fatalf("bounded overflow: %+v %v", a, err)
	}
	n.RecordInspectionLimit("secret\n@channel", 1000, "prefix_notify", "fail_open", "json_memory")
	n.RecordInspectionLimit("app.example", 1000, "prefix_notify", "allowed_partial", "RAW_SECRET")
	now = now.Add(time.Duration(s.CooldownMin) * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true})
	for _, b := range rc.bodies {
		if strings.Contains(b, "secret") || strings.Contains(b, "RAW_SECRET") || strings.Contains(b, "@channel") {
			t.Fatalf("unsafe alert: %s", b)
		}
	}
	s.Enabled = false
	n.Apply(s)
	n.RecordInspectionLimit("app.example", 1000, "prefix_notify", "allowed_partial", "fields")
	if len(n.inspection) != 0 {
		t.Fatal("disabled notifier retained requests")
	}
}
