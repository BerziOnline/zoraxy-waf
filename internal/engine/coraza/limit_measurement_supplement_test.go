package coraza

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

// Separates exact value bytes from encoded body bytes and empty multipart values.
func TestLimitMeasurementSupplement(t *testing.T) {
	if os.Getenv("LIMIT_MEASUREMENTS") != "1" {
		t.Skip("LIMIT_MEASUREMENTS=1")
	}
	e := fieldEngine(t, 10000)
	type entry struct {
		name, ct, body string
		fields         int
	}
	var cases []entry
	for _, size := range []int{64 << 10, 128 << 10} {
		cases = append(cases, entry{fmt.Sprintf("json-value-%d", size), "application/json", `{"v":"` + strings.Repeat("a", size) + `"}`, 1}, entry{fmt.Sprintf("form-value-%d", size), "application/x-www-form-urlencoded", "v=" + strings.Repeat("a", size), 1})
	}
	part := "--b\r\nContent-Disposition: form-data; name=x\r\n\r\n\r\n"
	end := "--b--\r\n"
	n := ((128 << 10) - len(end)) / len(part)
	cases = append(cases, entry{"multipart-empty-maximum", "multipart/form-data; boundary=b", strings.Repeat(part, n) + end, n})
	var b strings.Builder
	count := 0
	for {
		p := "--b\r\nContent-Disposition: form-data; name=" + strconv.FormatInt(int64(count), 36) + "\r\n\r\n\r\n"
		if b.Len()+len(p)+len(end) > 128<<10 {
			break
		}
		b.WriteString(p)
		count++
	}
	b.WriteString(end)
	cases = append(cases, entry{"multipart-distinct-maximum", "multipart/form-data; boundary=b", b.String(), count})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := post("/submit", c.ct, c.body)
			opts := engine.Options{ParanoiaLevel: 1, MaxFields: 10000, FieldOverflow: config.FieldOverflowBlock}
			durations := make([]float64, 30)
			for i := range durations {
				start := time.Now()
				d, err := e.Inspect(context.Background(), req, opts)
				durations[i] = float64(time.Since(start)) / float64(time.Millisecond)
				if err != nil || d.Interrupted {
					t.Fatalf("%+v %v", d, err)
				}
			}
			sort.Float64s(durations)
			t.Logf("MEASURE name=%s bytes=%d fields=%d runs=30 p50_ms=%.3f p95_ms=%.3f max_ms=%.3f", c.name, len(c.body), c.fields, (durations[14]+durations[15])/2, durations[28], durations[29])
		})
	}
}
