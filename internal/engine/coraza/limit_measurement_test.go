package coraza

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

// Opt-in repeatable PL1 calibration. Payloads are synthetic, never live traffic.
func TestLimitMeasurements(t *testing.T) {
	if os.Getenv("LIMIT_MEASUREMENTS") != "1" {
		t.Skip("LIMIT_MEASUREMENTS=1")
	}
	e := fieldEngine(t, 10000, 8)
	host, _ := os.Hostname()
	t.Logf("machine=%s runs=30 PL=1", host)
	type sample struct {
		name, ct, body string
		fields         int
	}
	var cases []sample
	for _, size := range []int{64 << 10, 128 << 10} {
		cases = append(cases, sample{fmt.Sprintf("json-%d", size), "application/json", `{"v":"` + strings.Repeat("a", size-8) + `"}`, 1})
		cases = append(cases, sample{fmt.Sprintf("form-%d", size), "application/x-www-form-urlencoded", "v=" + strings.Repeat("a", size-2), 1})
	}
	// Shortest conventional CRLF multipart framing, one-byte boundary and name,
	// one-byte value. Repeated names still represent individual field values.
	part := "--b\r\nContent-Disposition: form-data; name=x\r\n\r\na\r\n"
	end := "--b--\r\n"
	n := ((128 << 10) - len(end)) / len(part)
	body := strings.Repeat(part, n) + end
	t.Logf("multipart part_bytes=%d parts=%d body_bytes=%d next_bytes=%d", len(part), n, len(body), len(body)+len(part))
	cases = append(cases, sample{"multipart-maximum", "multipart/form-data; boundary=b", body, n})
	for _, count := range []int{100, 300, 900, 2000} {
		cases = append(cases, sample{fmt.Sprintf("json-fields-%d", count), "application/json", fillerJSON(count-1, "last", "v"), count}, sample{fmt.Sprintf("form-fields-%d", count), "application/x-www-form-urlencoded", fillerForm(count-1, "last=v"), count})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := post("/submit", c.ct, c.body)
			opts := engine.Options{ParanoiaLevel: 1, MaxFields: 10000, FieldOverflow: config.FieldOverflowBlock}
			if _, err := e.Inspect(context.Background(), r, opts); err != nil {
				t.Fatal(err)
			}
			times := make([]float64, 30)
			for i := range times {
				start := time.Now()
				d, err := e.Inspect(context.Background(), r, opts)
				times[i] = float64(time.Since(start)) / float64(time.Millisecond)
				if err != nil || d.Interrupted {
					t.Fatalf("unexpected decision %+v %v", d, err)
				}
			}
			sort.Float64s(times)
			t.Logf("MEASURE name=%s bytes=%d fields=%d runs=%d p50_ms=%.3f p95_ms=%.3f max_ms=%.3f", c.name, len(c.body), c.fields, len(times), (times[14]+times[15])/2, times[28], times[29])
		})
	}
	// The attack is after 8 parts: a rejecting field cap would report 200005;
	// detection by 930xxx proves text parts beyond it are still inspected.
	ct, mp := multipartWithFiller(20)
	d := runFields(t, e, post("/submit", ct, mp), 8, config.FieldOverflowBlock)
	if d.FieldLimit || !hasRuleInRange(d, 930000, 930999) {
		t.Fatalf("multipart cap semantics changed: %+v", d)
	}
	t.Logf("MULTIPART_NOT_CAPPED limit=8 text_parts=21 rules=%v", ruleIDs(d))
}
