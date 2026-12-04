package coraza

// Inspection coverage: an attack must never pass only because it sits behind
// filler. Two ways were found 2026-11-10: behind Coraza's argument limit
// (1000 values; the reader stops there) and behind the body inspection limit
// (truncated JSON does not parse, so no argument exists at all).
//
// COVERAGE_PROBE=1 logs the behaviour instead of asserting (measurement).

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/engine"
)

const coverageAttack = "../../../../etc/passwd"

func jsonWithFiller(n int, nested bool) string {
	var b strings.Builder
	b.WriteString("{")
	if nested {
		b.WriteString(`"rows":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"v":%d}`, i)
		}
		b.WriteString(`],`)
	} else {
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, `"f%d":%d,`, i, i)
		}
	}
	fmt.Fprintf(&b, `"name":%q}`, coverageAttack)
	return b.String()
}

func formWithFiller(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "f%d=%d&", i, i)
	}
	b.WriteString("name=" + q(coverageAttack))
	return b.String()
}

func multipartWithFiller(n int) (ctype, body string) {
	const bd = "----covbound"
	var b strings.Builder
	part := func(name, val string) {
		fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=%q\r\n\r\n%s\r\n", bd, name, val)
	}
	for i := 0; i < n; i++ {
		part(fmt.Sprintf("f%d", i), fmt.Sprint(i))
	}
	part("name", coverageAttack)
	fmt.Fprintf(&b, "--%s--\r\n", bd)
	return "multipart/form-data; boundary=" + bd, b.String()
}

type coverageCase struct {
	name string
	req  *engine.Request
}

func coverageCases() []coverageCase {
	var cs []coverageCase
	for _, n := range []int{10, 998, 999, 1000, 1001, 5000} {
		cs = append(cs, coverageCase{fmt.Sprintf("json flat, attack behind %d fields", n), post("/api/x", "application/json", jsonWithFiller(n, false))})
		cs = append(cs, coverageCase{fmt.Sprintf("json nested, attack behind %d fields", n), post("/api/x", "application/json", jsonWithFiller(n, true))})
		cs = append(cs, coverageCase{fmt.Sprintf("form, attack behind %d fields", n), post("/submit", "application/x-www-form-urlencoded", formWithFiller(n))})
		ct, body := multipartWithFiller(n)
		cs = append(cs, coverageCase{fmt.Sprintf("multipart, attack behind %d fields", n), post("/submit", ct, body)})
		cs = append(cs, coverageCase{fmt.Sprintf("query, attack behind %d fields", n), get("/search?" + formWithFiller(n))})
		cs = append(cs, coverageCase{fmt.Sprintf("query, SQL injection behind %d fields", n), get("/search?" + strings.TrimSuffix(formWithFiller(n), "name="+q(coverageAttack)) + "id=" + q("1' OR '1'='1' UNION SELECT password FROM users--"))})
		cs = append(cs, coverageCase{fmt.Sprintf("form, SQL injection behind %d fields", n), post("/submit", "application/x-www-form-urlencoded", strings.TrimSuffix(formWithFiller(n), "name="+q(coverageAttack))+"id="+q("1' OR '1'='1' UNION SELECT password FROM users--"))})
	}
	return cs
}

// truncated returns what the core sends for a body larger than the
// inspection limit: the first limit bytes, flagged.
func truncated(r *engine.Request, limit int) *engine.Request {
	c := *r
	if len(c.Body) > limit {
		c.Body = c.Body[:limit]
		c.BodyTruncated = true
	}
	return &c
}

func truncationCases() []coverageCase {
	const limit = 64 << 10
	pad := strings.Repeat("A", limit+4096)
	var cs []coverageCase
	// attack at the start, filler pushes the body over the limit
	cs = append(cs, coverageCase{"json, attack first, body over the limit", truncated(post("/api/x", "application/json", fmt.Sprintf(`{"name":%q,"pad":%q}`, coverageAttack, pad)), limit)})
	cs = append(cs, coverageCase{"json nested, attack first, body over the limit", truncated(post("/api/x", "application/json", fmt.Sprintf(`{"a":{"name":%q},"pad":%q}`, coverageAttack, pad)), limit)})
	cs = append(cs, coverageCase{"form, attack first, body over the limit", truncated(post("/submit", "application/x-www-form-urlencoded", "name="+q(coverageAttack)+"&pad="+pad), limit)})
	ct, _ := multipartWithFiller(0)
	mp := fmt.Sprintf("------covbound\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\n%s\r\n------covbound\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n%s\r\n------covbound--\r\n", coverageAttack, pad)
	cs = append(cs, coverageCase{"multipart, attack first, body over the limit", truncated(post("/submit", ct, mp), limit)})
	// attack behind the inspected prefix: the engine never receives it
	cs = append(cs, coverageCase{"json, attack behind the inspected prefix", truncated(post("/api/x", "application/json", fmt.Sprintf(`{"pad":%q,"name":%q}`, pad, coverageAttack)), limit)})
	cs = append(cs, coverageCase{"form, attack behind the inspected prefix", truncated(post("/submit", "application/x-www-form-urlencoded", "pad="+pad+"&name="+q(coverageAttack)), limit)})
	// attack in the prefix, cut inside a later nested structure
	cs = append(cs, coverageCase{"json, attack in prefix, cut inside nested array", truncated(post("/api/x", "application/json", fmt.Sprintf(`{"a":[{"name":%q}],"rows":[{"pad":%q}]}`, coverageAttack, pad)), limit)})
	cs = append(cs, coverageCase{"xml, attack first, body over the limit", truncated(post("/api/x", "application/xml", fmt.Sprintf(`<r><name>%s</name><pad>%s</pad></r>`, coverageAttack, pad)), limit)})
	return cs
}

func describe(d engine.Decision) string {
	return fmt.Sprintf("blocked=%-5v score=%-3d rules=%v", d.Interrupted, d.AnomalyScore, ruleIDs(d))
}

func TestCoverageProbe(t *testing.T) {
	if os.Getenv("COVERAGE_PROBE") == "" {
		t.Skip("measurement only: COVERAGE_PROBE=1")
	}
	for _, c := range append(coverageCases(), truncationCases()...) {
		d := inspect(t, c.req, engine.Options{})
		t.Logf("%-52s %7d B  %s", c.name, len(c.req.Body), describe(d))
	}
	// false positive: CRS 930120 on a nested JSON key that starts like a dotfile
	for _, k := range []string{"profile", "history", "profile_image", "credentials", "coverage", "forward"} {
		d := inspect(t, post("/api/x", "application/json", fmt.Sprintf(`{"chart_data":{%q:"x"}}`, k)), engine.Options{})
		t.Logf("json key chart_data.%-16s %s", k, describe(d))
		d = inspect(t, post("/api/x", "application/json", fmt.Sprintf(`{%q:"x"}`, k)), engine.Options{})
		t.Logf("json key (top level) %-16s %s", k, describe(d))
	}
}
