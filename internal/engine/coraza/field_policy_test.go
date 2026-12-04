package coraza

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

func fieldEngine(t *testing.T, limits ...int) *Engine {
	t.Helper()
	v := make([]config.FieldConfiguration, 0, len(limits))
	for _, n := range limits {
		v = append(v, config.FieldConfiguration{ParanoiaLevel: 1, MaxFields: n})
	}
	e, err := NewWithConfigurations(v, 5, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e
}
func runFields(t *testing.T, e *Engine, r *engine.Request, n int, mode string, ex ...engine.Exclusion) engine.Decision {
	t.Helper()
	d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, MaxFields: n, FieldOverflow: mode, Exclusions: ex})
	if err != nil {
		t.Fatal(err)
	}
	return d
}
func fieldRequest(kind string, n int, last string) *engine.Request {
	switch kind {
	case "url":
		return limitReq("GET", "/api?"+fillerForm(n-1, "last="+q(last)), "", "")
	case "form":
		return limitReq("POST", "/api", "application/x-www-form-urlencoded", fillerForm(n-1, "last="+q(last)))
	default:
		return limitReq("POST", "/api", "application/json", fillerJSON(n-1, "last", last))
	}
}

func TestConfigurableFieldModes(t *testing.T) {
	e := fieldEngine(t, 8, 1200)
	for _, n := range []int{8, 1200} {
		for _, mode := range []string{config.FieldOverflowBlock, config.FieldOverflowPrefix} {
			for _, kind := range []string{"url", "form", "json"} {
				for _, delta := range []int{-1, 0, 1} {
					t.Run(fmt.Sprintf("%d/%s/%s/%+d", n, mode, kind, delta), func(t *testing.T) {
						d := runFields(t, e, fieldRequest(kind, n+delta, "v"), n, mode)
						if d.FieldLimit != (delta > 0) || d.Interrupted != (delta > 0 && mode == config.FieldOverflowBlock) {
							t.Fatalf("unexpected coverage/action: %+v", d)
						}
						if delta > 0 && mode == config.FieldOverflowBlock && d.Status != 400 {
							t.Fatal(d.Status)
						}
						d = runFields(t, e, fieldRequest(kind, n+delta, limitSQLi), n, mode)
						if delta <= 0 {
							if !d.Interrupted || !hasRuleInRange(d, 942000, 942999) {
								t.Fatalf("attack in inspected field missing: %+v", d)
							}
						} else if mode == config.FieldOverflowPrefix && kind != "url" && d.Interrupted {
							t.Fatalf("unseen body tail must not be advertised inspected: %+v", d)
						}
						// URL raw URI remains a separate CRS target, even behind the argument cap.
					})
				}
			}
		}
	}
}

func TestFieldPolicySingleTransactionAndExceptions(t *testing.T) {
	e := fieldEngine(t, 8)
	for _, mode := range []string{config.FieldOverflowBlock, config.FieldOverflowPrefix} {
		r := fieldRequest("json", 8, "v")
		r.RawURI = "/api?" + fillerForm(7, "last=v")
		if d := runFields(t, e, r, 8, mode); d.FieldLimit || d.Interrupted {
			t.Fatalf("per-source, not total count: %+v", d)
		}
		r = fieldRequest("json", 9, "v")
		r.Body = []byte(`{"safe":"` + limitSQLi + `","sibling":"` + limitSQLi + `",` + fillerJSON(8, "last", "v")[1:])
		r.Header["Content-Length"] = []string{fmt.Sprint(len(r.Body))}
		// A targeted exception must not suppress attacks in siblings.
		d := runFields(t, e, r, 8, mode, engine.Exclusion{AllRules: true, Argument: "json.safe"})
		if !d.Interrupted || (mode == config.FieldOverflowPrefix && !hasRuleInRange(d, 942000, 942999)) {
			t.Fatalf("sibling bypass: %+v", d)
		}
	}
	for _, kind := range []string{"url", "form", "json"} {
		for _, id := range []int{config.FieldLimitRuleURL, config.FieldLimitRuleBody} {
			d := runFields(t, e, fieldRequest(kind, 9, "v"), 8, config.FieldOverflowBlock, engine.Exclusion{RuleID: id})
			wantBlock := kind == "url" && id == config.FieldLimitRuleBody
			if d.Interrupted != wantBlock || !d.FieldLimit {
				t.Fatalf("%s exception %d: %+v", kind, id, d)
			}
		}
	}
	// Repeat values and nested arrays count, not distinct keys/array metadata.
	for _, body := range []string{`{"a":[1,2,3,4,5,6,7,8]}`, `{"a":1,"a":2,"a":3,"a":4,"a":5,"a":6,"a":7,"a":8}`} {
		if d := runFields(t, e, limitReq("POST", "/api", "application/json", body), 8, config.FieldOverflowBlock); d.FieldLimit || d.Interrupted {
			t.Fatalf("exact scalar count: %+v", d)
		}
	}
	if d := runFields(t, e, limitReq("POST", "/api", "application/x-www-form-urlencoded", strings.Repeat("a=v&", 8)+"a=v"), 8, config.FieldOverflowBlock); !d.FieldLimit {
		t.Fatal("duplicate names bypassed cap")
	}
}

func memoryBody() string {
	var b strings.Builder
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, `{"%s%d":`, strings.Repeat("k", 200), i)
	}
	b.WriteString(fillerJSON(900, "last", "v"))
	b.WriteString(strings.Repeat("}", 10))
	return b.String()
}
func TestFieldPolicyResourceExhaustion(t *testing.T) {
	e := fieldEngine(t, 1200)
	for _, mode := range []string{config.FieldOverflowBlock, config.FieldOverflowPrefix} {
		for _, cut := range []bool{false, true} {
			r := limitReq("POST", "/api", "application/json", memoryBody())
			r.BodyTruncated = cut
			for _, ex := range [][]engine.Exclusion{nil, {{RuleID: 200002}, {RuleID: 200004}, {RuleID: 200005}}} {
				d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, MaxFields: 1200, FieldOverflow: mode, Exclusions: ex})
				if !errors.Is(err, engine.ErrResourceLimit) || d.InspectionLimit != "json_memory" || d.Interrupted {
					t.Fatalf("memory budget must be explicit despite exceptions: %s cut=%v %+v %v", mode, cut, d, err)
				}
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.Inspect(ctx, fieldRequest("json", 1, "v"), engine.Options{ParanoiaLevel: 1, MaxFields: 1200}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := e.Inspect(context.Background(), fieldRequest("json", 1, "v"), engine.Options{ParanoiaLevel: 1, MaxFields: 1199}); err == nil {
		t.Fatal("uncompiled request compiled an engine")
	}
}
func TestFieldPolicyConcurrentIsolation(t *testing.T) {
	e := fieldEngine(t, 8, 16)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			n := 8
			if i%2 == 0 {
				n = 16
			}
			d, err := e.Inspect(context.Background(), fieldRequest("json", 12, "v"), engine.Options{ParanoiaLevel: 1, MaxFields: n, FieldOverflow: config.FieldOverflowBlock})
			if err != nil || d.Interrupted != (n == 8) || d.FieldLimit != (n == 8) {
				t.Errorf("n=%d: %+v %v", n, d, err)
			}
		}(i)
	}
	wg.Wait()
	if len(e.wafs) != 2 {
		t.Fatal(len(e.wafs))
	}
}
