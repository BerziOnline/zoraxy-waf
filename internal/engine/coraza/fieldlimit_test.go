package coraza

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

// fillerForm returns n harmless fields as a query string or form body,
// followed by tail; fillerJSON the same as a flat JSON object.
func fillerForm(n int, tail string) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "f%d=v&", i)
	}
	return b.String() + tail
}

func fillerJSON(n int, tailKey, tailValue string) string {
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `"f%d":"v",`, i)
	}
	fmt.Fprintf(&b, `%q:%q}`, tailKey, tailValue)
	return b.String()
}

func limitReq(method, uri, ctype, body string) *engine.Request {
	h := map[string][]string{"User-Agent": {"Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"}, "Accept": {"*/*"}}
	if body != "" {
		h["Content-Type"] = []string{ctype}
		h["Content-Length"] = []string{fmt.Sprint(len(body))}
	}
	return &engine.Request{Method: method, RawURI: uri, Host: "shop.example", ClientIP: "203.0.113.10", Header: h, Body: []byte(body)}
}

const limitSQLi = "1 UNION SELECT username,password FROM users"

// A request over the field limit is rejected with 400 instead of passing with
// the fields behind the limit unseen; exactly at the limit nothing changes.
func TestFieldLimitRejects(t *testing.T) {
	n := config.FieldLimit
	cases := []struct {
		name string
		req  *engine.Request
		rule int
	}{
		{"query", limitReq("GET", "/search?"+fillerForm(n, "id="+q(limitSQLi)), "", ""), config.FieldLimitRuleURL},
		{"form", limitReq("POST", "/submit", "application/x-www-form-urlencoded", fillerForm(n, "id="+q(limitSQLi))), config.FieldLimitRuleBody},
		{"json", limitReq("POST", "/api", "application/json", fillerJSON(n, "id", limitSQLi)), config.FieldLimitRuleBody},
	}
	for _, c := range cases {
		d := inspect(t, c.req, engine.Options{})
		if !d.Interrupted || d.Status != 400 || !d.FieldLimit || len(d.Matches) != 1 || d.Matches[0].RuleID != c.rule {
			t.Errorf("%s: an attack behind %d fields must be rejected by rule %d with 400: interrupted=%v status=%d limit=%v rules=%v", c.name, n, c.rule, d.Interrupted, d.Status, d.FieldLimit, ruleIDs(d))
		}
	}
	// Exactly the limit: every field is read and nothing is rejected.
	for name, r := range map[string]*engine.Request{
		"query": limitReq("GET", "/search?"+fillerForm(n-1, "last=v"), "", ""),
		"form":  limitReq("POST", "/submit", "application/x-www-form-urlencoded", fillerForm(n-1, "last=v")),
		"json":  limitReq("POST", "/api", "application/json", fillerJSON(n-1, "last", "v")),
	} {
		if d := inspect(t, r, engine.Options{}); d.Interrupted || d.FieldLimit {
			t.Errorf("%s: %d fields are within the limit: interrupted=%v limit=%v rules=%v", name, n, d.Interrupted, d.FieldLimit, ruleIDs(d))
		}
	}
	d := inspect(t, limitReq("POST", "/api", "application/json", fillerJSON(n-1, "id", limitSQLi)), engine.Options{})
	if !d.Interrupted || d.FieldLimit || !hasRuleInRange(d, 942000, 942999) {
		t.Errorf("an attack in field %d must be found by the SQL injection rules: limit=%v rules=%v", n, d.FieldLimit, ruleIDs(d))
	}
}

// An exception for the limit lets the request pass with its first fields
// inspected; the decision still says that fields were dropped. The exception
// for the body rule lifts the limit of the body only, the one for the URL
// rule lifts both (the flag of the URL also trips the body rule).
func TestFieldLimitException(t *testing.T) {
	n := config.FieldLimit
	for _, id := range []int{config.FieldLimitRuleURL, config.FieldLimitRuleBody} {
		ex := engine.Options{Exclusions: []engine.Exclusion{{RuleID: id}}}
		for name, r := range map[string]*engine.Request{
			"query": limitReq("GET", "/search?"+fillerForm(n+50, "last=v"), "", ""),
			"json":  limitReq("POST", "/api", "application/json", fillerJSON(n+50, "last", "v")),
		} {
			d := inspect(t, r, ex)
			if name == "query" && id == config.FieldLimitRuleBody {
				if !d.Interrupted || d.Status != 400 || len(d.Matches) != 1 || d.Matches[0].RuleID != config.FieldLimitRuleURL {
					t.Errorf("the exception for the body rule must leave the limit of the URL in place: interrupted=%v rules=%v", d.Interrupted, ruleIDs(d))
				}
				continue
			}
			if d.Interrupted || !d.FieldLimit {
				t.Errorf("exception %d, %s: a harmless request over the limit must pass and report the limit: interrupted=%v limit=%v rules=%v", id, name, d.Interrupted, d.FieldLimit, ruleIDs(d))
			}
		}
		// The first fields are still inspected.
		body := `{"id":` + fmt.Sprintf("%q", limitSQLi) + "," + fillerJSON(n+50, "last", "v")[1:]
		if d := inspect(t, limitReq("POST", "/api", "application/json", body), ex); !d.Interrupted || !d.FieldLimit || !hasRuleInRange(d, 942000, 942999) {
			t.Errorf("exception %d: an attack within the first fields must still be found: %v", id, ruleIDs(d))
		}
	}
	// An exception for another rule does not lift the limit.
	if d := inspect(t, limitReq("POST", "/api", "application/json", fillerJSON(n+50, "last", "v")), engine.Options{Exclusions: []engine.Exclusion{{RuleID: 942100}}}); !d.Interrupted || d.Status != 400 {
		t.Errorf("another exception must not lift the field limit: %v", ruleIDs(d))
	}
}

// An attack behind many multipart fields does not pass either: the engine
// reads it or rejects the request.
func TestFieldLimitMultipart(t *testing.T) {
	var b strings.Builder
	part := func(name, value string) {
		fmt.Fprintf(&b, "--XX\r\nContent-Disposition: form-data; name=%q\r\n\r\n%s\r\n", name, value)
	}
	for i := 0; i < config.FieldLimit+500; i++ {
		part(fmt.Sprintf("f%d", i), "v")
	}
	part("id", limitSQLi)
	b.WriteString("--XX--\r\n")
	d := inspect(t, limitReq("POST", "/upload", "multipart/form-data; boundary=XX", b.String()), engine.Options{})
	if !d.Interrupted || !(hasRuleInRange(d, 942000, 942999) || d.FieldLimit) {
		t.Errorf("an attack behind %d multipart fields must be rejected: interrupted=%v limit=%v rules=%v", config.FieldLimit+500, d.Interrupted, d.FieldLimit, ruleIDs(d))
	}
	t.Logf("multipart, attack behind %d fields: limit=%v rules=%v", config.FieldLimit+500, d.FieldLimit, ruleIDs(d))
}

// A cut body is not rejected just for its truncation. An independent JSON
// memory exhaustion must still be explicit and use the host failure policy;
// otherwise the inspected prefix must continue to detect attacks.
func TestCutJSONStillInspected(t *testing.T) {
	cut := func(s string, n int) string {
		if len(s) > n {
			return s[:n]
		}
		return s
	}
	// Fewer fields than the limit, but every leaf carries a 2 KB parent path:
	// the flattened form is far over Coraza's budget of 8 times the body.
	var long strings.Builder
	key := strings.Repeat("k", 200)
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&long, `,"%s%d":{"x":1`, key, i)
	}
	for i := 0; i < 900; i++ {
		fmt.Fprintf(&long, `,"v%d":1`, i)
	}
	long.WriteString(strings.Repeat("}", 10))
	var many strings.Builder // fewer fields than the limit: only the cut breaks the JSON
	for i := 0; many.Len() < 60*1024; i++ {
		fmt.Fprintf(&many, `,"f%d":"%s"`, i, strings.Repeat("some text ", 25))
	}
	// The budget exhaustion is reported also when the body arrives complete.
	opts := engine.Options{ParanoiaLevel: 1, FieldOverflow: config.FieldOverflowBlock}
	if d, err := shared.Inspect(context.Background(), limitReq("POST", "/api", "application/json", `{"id":"42"`+long.String()+`}`), opts); !errors.Is(err, engine.ErrResourceLimit) || d.InspectionLimit != "json_memory" {
		t.Fatalf("fixture must exhaust the JSON memory budget: %+v %v", d, err)
	}
	for name, c := range map[string]struct{ head, rest string }{
		"over the memory budget":                {`"id":"` + limitSQLi + `"`, long.String()},
		"over the memory budget, attack behind": {`"a":"42"`, long.String() + `,"id":"` + limitSQLi + `","b":"` + strings.Repeat("x", 200) + `"`},
		"fields under the limit":                {`"id":"` + limitSQLi + `"`, many.String()},
	} {
		rest := c.rest
		body := `{` + c.head + rest + `}`
		body = cut(body, len(body)-40) // cut inside the structure, as Zoraxy cuts at the size limit
		r := limitReq("POST", "/api", "application/json", body)
		r.BodyTruncated = true
		d, err := shared.Inspect(context.Background(), r, opts)
		if name == "fields under the limit" || name == "over the memory budget" {
			if err != nil || !d.Interrupted || !hasRuleInRange(d, 942000, 942999) {
				t.Fatalf("cut prefix attack missed: %+v %v", d, err)
			}
			if name == "over the memory budget" && d.InspectionLimit != "json_memory" {
				t.Fatalf("known attack must retain partial-coverage metadata: %+v", d)
			}
		} else if !errors.Is(err, engine.ErrResourceLimit) || d.InspectionLimit != "json_memory" {
			t.Fatalf("%s: memory exhaustion hidden: %+v %v", name, d, err)
		}
		// The same body without the attack passes as clean, or is rejected
		// for a limit, but never for the cut itself.
		cleanBody := `{"id":"42"` + rest + `}`
		clean := limitReq("POST", "/api", "application/json", cut(cleanBody, len(cleanBody)-40))
		clean.BodyTruncated = true
		cleanDecision, cleanErr := shared.Inspect(context.Background(), clean, opts)
		if cleanErr != nil && (!errors.Is(cleanErr, engine.ErrResourceLimit) || cleanDecision.InspectionLimit != "json_memory") {
			t.Fatal(cleanErr)
		}
		if d := cleanDecision; d.Interrupted && !d.FieldLimit {
			for _, m := range d.Matches {
				if m.RuleID == 200002 || m.RuleID == 200003 {
					t.Errorf("%s: a clean cut body must not be rejected for the cut: %v", name, ruleIDs(d))
				}
			}
		}
	}
}
