package coraza

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	corazawaf "github.com/corazawaf/coraza/v3"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

func numbers(n int) string { return strings.TrimSuffix(strings.Repeat("0,", n), ",") }
func arrays(n int) string  { return strings.Repeat("[", n) + "0" + strings.Repeat("]", n) }
func padded(s string, n int) string {
	return s + strings.Repeat(" ", max(0, n-len(s)))
}

// chart is a harmless document: few bytes per value, but a long name for each.
func chart(n int, q string) string {
	return `{"dashboard":{"panels":[{"series":[{"values":[` + numbers(n) + `]}]}]},"q":"` + q + `"}`
}

func inspectJSON(t *testing.T, e *Engine, body string, cut bool) (engine.Decision, error) {
	t.Helper()
	r := limitReq("POST", "/api", "application/json", body)
	r.BodyTruncated = cut
	return e.Inspect(t.Context(), r, engine.Options{ParanoiaLevel: 1, MaxFields: 1000})
}

// Values with long names must not end the check early: everything behind them
// would go unseen, and ordinary charts and drawings look like this.
func TestSmallJSONWithLongNamesIsCheckedToTheEnd(t *testing.T) {
	e := fieldEngine(t, 1000)
	drawing := func(q string) string {
		return `{"document":{"layers":[{"strokes":[{"points":[` + strings.TrimSuffix(strings.Repeat("[1,2],", 450), ",") + `]}]}]},"q":"` + q + `"}`
	}
	for name, doc := range map[string]func(string) string{
		"chart, 100 numbers": func(q string) string { return chart(100, q) },
		"chart, 990 numbers": func(q string) string { return chart(990, q) },
		"drawing":            drawing,
		"lists 70 deep":      func(q string) string { return `{"x":` + arrays(70) + `,"q":"` + q + `"}` },
	} {
		if d, err := inspectJSON(t, e, doc("hello"), false); err != nil || d.Interrupted || d.InspectionLimit != "" {
			t.Errorf("%s: harmless document not checked to the end: %q %v %v", name, d.InspectionLimit, ruleIDs(d), err)
		}
		for _, cut := range []bool{false, true} {
			if d, err := inspectJSON(t, e, doc(limitSQLi), cut); err != nil || !d.Interrupted || !hasRuleInRange(d, 942000, 942999) {
				t.Errorf("%s, cut=%t: attack behind the values missed: %q %v %v", name, cut, d.InspectionLimit, ruleIDs(d), err)
			}
		}
	}
}

// The unpacked size decides, not the size of the body: spaces must not buy a
// check that outlasts the time limit.
func TestUnpackedJSONIsBounded(t *testing.T) {
	e := fieldEngine(t, 1000)
	names := ""
	for i := 0; i < 10; i++ {
		names += fmt.Sprintf(`{"%s%d":`, strings.Repeat("k", 50), i)
	}
	for size, want := range map[[2]int]int{{100, 1000}: 129536, {128 << 10, 1000}: 195072, {100, 4000}: 321536, {100, 10000}: 512 << 10, {128 << 10, 10000}: 771072} {
		if got := jsonBudget(size[0], size[1]); got != want {
			t.Errorf("%d bytes, %d fields: %d, want %d", size[0], size[1], got, want)
		}
	}
	for name, body := range map[string]string{
		"lists 700 deep": `{"x":` + arrays(700) + `,"q":"` + limitSQLi + `"}`,
		"long names":     `{"x":` + names + `[` + numbers(950) + `]` + strings.Repeat("}", 10) + `,"q":"` + limitSQLi + `"}`,
	} {
		for _, size := range []int{0, 64 << 10, 128 << 10} {
			start := time.Now()
			d, err := inspectJSON(t, e, padded(body, size), false)
			if !errors.Is(err, engine.ErrResourceLimit) || d.InspectionLimit != "json_memory" || d.Interrupted {
				t.Errorf("%s, %d bytes: want the JSON limit, got %q %v %v", name, size, d.InspectionLimit, ruleIDs(d), err)
			}
			// The attack at the start is still named.
			if d, err := inspectJSON(t, e, padded(`{"a":"`+limitSQLi+`",`+body[1:], size), false); err != nil || !d.Interrupted || !hasRuleInRange(d, 942000, 942999) {
				t.Errorf("%s, %d bytes: attack at the start: %v %v", name, size, ruleIDs(d), err)
			}
			t.Logf("%s, %d bytes: %s", name, size, time.Since(start))
		}
	}
}

// lateContext runs out of time at the given question for it.
type lateContext struct {
	context.Context
	left int
}

func (c *lateContext) Err() error {
	if c.left--; c.left < 0 {
		return context.DeadlineExceeded
	}
	return nil
}

// A request with a rest that cannot be checked stays one, whenever the time
// runs out. It must not become a failed check, which may pass.
func TestTooLittleTimeDoesNotHideTheJSONLimit(t *testing.T) {
	e := fieldEngine(t, 1000)
	for body, limit := range map[string]string{
		`{"x":` + arrays(900) + `}`:                                 "json_memory",
		`{"x":` + arrays(1100) + `}`:                                "json_depth",
		`{"many":[` + numbers(1000) + `],"x":` + arrays(1100) + `}`: "json_depth", // behind the field limit
	} {
		r := limitReq("POST", "/api", "application/json", body)
		for left := 0; left < 12; left++ {
			d, err := e.Inspect(&lateContext{t.Context(), left}, r, engine.Options{ParanoiaLevel: 1, MaxFields: 1000})
			if !errors.Is(err, engine.ErrResourceLimit) || d.InspectionLimit != limit {
				t.Errorf("%s, time over at question %d: %q %v", limit, left, d.InspectionLimit, err)
			}
		}
	}
	// A client that left is no reason to measure.
	gone, leave := context.WithCancel(t.Context())
	leave()
	if d, err := e.Inspect(gone, limitReq("POST", "/api", "application/json", arrays(1100)), engine.Options{ParanoiaLevel: 1, MaxFields: 1000}); !errors.Is(err, context.Canceled) || d.InspectionLimit != "" {
		t.Errorf("client left: %q %v", d.InspectionLimit, err)
	}
	// Everything else stays a failed check.
	for _, r := range []*engine.Request{
		limitReq("POST", "/api", "application/json", `{"x":[1,2,3]}`),
		limitReq("POST", "/api", "text/plain", arrays(1100)),
	} {
		if d, err := e.Inspect(&lateContext{t.Context(), 0}, r, engine.Options{ParanoiaLevel: 1, MaxFields: 1000}); !errors.Is(err, context.DeadlineExceeded) || d.InspectionLimit != "" {
			t.Errorf("%s: %q %v", r.Header["Content-Type"], d.InspectionLimit, err)
		}
	}
}

// Real text and many fields stay within the limit.
func TestFullSizedJSONStaysCheckable(t *testing.T) {
	e := fieldEngine(t, 1000, 4000)
	rows := make([]string, 0, 990)
	for i := 0; i < 990; i++ {
		rows = append(rows, fmt.Sprintf(`{"item":%d,"count":%d,"price":%d,"paid":true}`, i, i%7, i%90))
	}
	for name, c := range map[string]struct {
		body   string
		fields int
	}{
		"128 KB of text":   {`{"messages":[` + strings.TrimSuffix(strings.Repeat(`{"role":"user","content":"`+strings.Repeat("Please check the invoice. ", 60)+`"},`, 80), ",") + `]}`, 1000},
		"3960 fields":      {`{"shop":{"orders":{"list":[` + strings.Join(rows, ",") + `]}}}`, 4000},
		"over field limit": {`{"shop":{"orders":{"list":[` + strings.Join(rows, ",") + `]}}}`, 1000},
	} {
		d, err := e.Inspect(t.Context(), limitReq("POST", "/api", "application/json", c.body), engine.Options{ParanoiaLevel: 1, MaxFields: c.fields})
		if err != nil || d.InspectionLimit != "" {
			t.Errorf("%s (%d bytes): %q %v", name, len(c.body), d.InspectionLimit, err)
		}
		if over := name == "over field limit"; d.FieldLimit != over || d.Interrupted != over {
			t.Errorf("%s: field limit %v, blocked %v %v", name, d.FieldLimit, d.Interrupted, ruleIDs(d))
		}
	}
}

// Whatever jsonLimit lets through, Coraza must unpack to the end: otherwise a
// rest would stay unseen without the plugin having measured it.
func TestMeasuredJSONNeverMeetsCorazasOwnLimit(t *testing.T) {
	e := fieldEngine(t, 200)
	r := rand.New(rand.NewPCG(1, 2))
	word := func(n int) string {
		const letters = `abcxyz019._-\"é€😀 	`
		runes := []rune(letters)
		out := make([]rune, r.IntN(n))
		for i := range out {
			out[i] = runes[r.IntN(len(runes))]
		}
		return string(out)
	}
	var value func(depth int) any
	value = func(depth int) any {
		switch k := r.IntN(8); {
		case k < 2 && depth > 0:
			m := map[string]any{}
			for range r.IntN(6) {
				m[word(80)] = value(depth - 1)
			}
			return m
		case k < 5 && depth > 0:
			l := make([]any, r.IntN(14))
			for i := range l {
				l[i] = value(depth - 1)
			}
			return l
		case k == 5:
			return word(30)
		case k == 6:
			return r.IntN(1000)
		}
		return []any{true, nil, 1.5e-7, ""}[r.IntN(4)]
	}
	fit, cutOff := 0, 0
	for i := 0; i < 800; i++ {
		var doc any = map[string]any{"d": value(5), "e": value(5), "f": value(5)}
		for range r.IntN(12) { // long names around it
			doc = map[string]any{word(120): doc, "l": []any{}}
		}
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if jsonLimit(b, 200, jsonBudget(len(b), 200)) != "" {
			cutOff++
			continue
		}
		fit++
		if i%10 != 0 { // the rules are slow; FuzzJSONLimit compares many more without them
			continue
		}
		rq := limitReq("POST", "/api", "application/json", string(b))
		d, err := e.Inspect(t.Context(), rq, engine.Options{ParanoiaLevel: 1, MaxFields: 200, FieldOverflow: config.FieldOverflowPrefix})
		if err != nil || d.InspectionLimit != "" {
			t.Fatalf("%q %v: %s", d.InspectionLimit, err, b)
		}
	}
	if fit < 200 || cutOff < 20 {
		t.Fatalf("documents too uniform: %d fit, %d do not", fit, cutOff)
	}
	t.Logf("%d fit, %d do not", fit, cutOff)
}

// jsonLimit must agree with Coraza on every input. Malformed JSON matters most:
// if the plugin counted less than Coraza unpacks, the check could be made to
// outlast its time limit.
func FuzzJSONLimit(f *testing.F) {
	for _, s := range []string{
		`{"a":[1,"b",{"c":null}]}`, `}{][`, `"\\`, `{"a`, `{"a":"\\"`, `[[[[`, `{,:}`, ``, `{"a":1 "b":2}`, `7`, `"text"`,
		`[true[[[[0]]]]]`, `["a""[[[[[1]]]]"]`, `{["key",[[[1]]]]}`, `[(1],[2]`, "{\"a\":1}\n{\"b\":[2]}", "\ufeff{\"a\":1}", "[\x01\x01 1]", `{"a\u0041":"\ud83d\ude00"}`,
	} {
		f.Add([]byte(s), uint8(3), uint8(1))
		f.Add([]byte(s), uint8(200), uint8(40))
	}
	wafs := map[int]corazawaf.WAF{}
	for _, n := range []int{2, 20, 200, 10000} {
		w, err := corazawaf.NewWAF(corazawaf.NewWAFConfig().WithDirectives(fmt.Sprintf("SecRuleEngine On\nSecRequestBodyAccess On\nSecArgumentsLimit %d\nSecAction \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"", n)))
		if err != nil {
			f.Fatal(err)
		}
		wafs[n] = w
	}
	f.Fuzz(func(t *testing.T, b []byte, limit, repeat uint8) {
		fields := []int{2, 20, 200, 10000}[int(limit)%4]
		if repeat > 1 && len(b) < 400 { // long names and depth, which the budget is about
			b = append(bytes.Repeat(b[:len(b)/2], int(repeat)), b[len(b)/2:]...)
		}
		if len(b) == 0 {
			return
		}
		tx := wafs[fields].NewTransaction()
		defer tx.Close()
		tx.ProcessRequestHeaders()
		if _, _, err := tx.WriteRequestBody(b); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ProcessRequestBody(); err != nil {
			t.Fatal(err)
		}
		msg := tx.(variableState).Variables().RequestBodyErrorMsg().Get()
		want := ""
		switch {
		case strings.Contains(msg, "byte budget"):
			want = "json_memory"
		case strings.Contains(msg, "max recursion"):
			want = "json_depth"
		}
		got := jsonLimit(b, fields, max(corazaFactor*len(b), 4096))
		if got != want {
			t.Fatalf("%q, Coraza says %q for %q", got, msg, b)
		}
	})
}

func BenchmarkSmallJSON(b *testing.B) {
	e, err := New([]int{1}, 5)
	if err != nil {
		b.Fatal(err)
	}
	defer e.Close()
	for b.Loop() {
		r := limitReq("POST", "/api", "application/json", `{"user":"hello","items":[1,2,3],"note":"Please call back"}`)
		if _, err := e.Inspect(b.Context(), r, engine.Options{ParanoiaLevel: 1}); err != nil {
			b.Fatal(err)
		}
	}
}

// The measurement itself: the deepest documents with the longest rest.
func BenchmarkMeasureDeepJSON(b *testing.B) {
	rest := strings.Repeat("x", 120<<10)
	for name, body := range map[string][]byte{
		"objects": []byte(strings.Repeat(`{"":`, 1000) + `"` + rest + `"` + strings.Repeat("}", 1000)),
		"lists":   []byte(strings.Repeat("[", 300) + `"` + rest + `"` + strings.Repeat("]", 300)),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				jsonLimit(body, 1000, jsonBudget(len(body), 1000))
			}
		})
	}
}
