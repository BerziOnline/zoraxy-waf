package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestInspectionSummaryFitsDurableAlertBudget(t *testing.T) {
	rc := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(rc.handler))
	defer srv.Close()
	n := New("fixture", time.Now)
	s := Defaults()
	s.Enabled, s.EngineHealth, s.BurstCount, s.ExceptionExpiryDays = true, false, 0, 0
	s.Sinks = []Sink{{ID: "fixture", Format: "json", URL: srv.URL}}
	n.Apply(s)
	base := strings.Repeat(strings.Repeat("a", 60)+".", 3) + strings.Repeat("a", 60)
	for i := 0; i < maxInspectionKeys; i++ {
		host := fmt.Sprintf("h%02d.%s.net", i, base)
		if len(host) > 253 {
			t.Fatal("invalid fixture host length")
		}
		n.RecordInspectionLimit(host, 10000, "prefix_notify", "allowed_partial", "json_memory")
	}
	n.Tick(context.Background(), Probe{EngineOK: true})
	if rc.count() != 1 {
		t.Fatalf("coalesced limit notice must fit the outbox: deliveries=%d stats=%+v", rc.count(), n.Stats())
	}
	var a Alert
	if err := json.Unmarshal([]byte(rc.bodies[0]), &a); err != nil {
		t.Fatal(err)
	}
	dropped, err := strconv.ParseUint(a.Fields["coalesced_without_details"], 10, 64)
	if err != nil || dropped == 0 {
		t.Fatal("must disclose omitted per-host details", err)
	}
	total := dropped
	for _, v := range a.InspectionLimits {
		total += v.Count
	}
	if total != maxInspectionKeys {
		t.Fatalf("count lost during size reduction: %d", total)
	}
	if b, err := json.Marshal(a); err != nil || len(b) > maxAlertBytes {
		t.Fatalf("oversized final payload: %d %v", len(b), err)
	}
}
