package coraza

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/engine"
)

func TestGenericBodyForm(t *testing.T) {
	e, err := New([]int{1}, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, tc := range []struct {
		name, body string
		blocked    bool
	}{
		{"immich-empty", "", false}, {"set_unread-json", ` {"last_viewed_at":0,"channel_id":"a"}`, false},
		{"json-inspection", `{"message":"1' OR 1=1-- -"}`, true},
		{"plain-text", "not-json", true}, {"malformed-json", `{"a":`, true},
		{"form", "a=hello&b=world%20ok", false}, {"form-inspection", "a=1%27+OR+1%3D1--+-", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := post("/api/v4/users/a/posts/b/set_unread", "text/plain; charset=utf-8", tc.body)
			d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, Exclusions: []engine.Exclusion{{RuleID: 920420, Protocol: "body-form"}, {RuleID: 920180, Protocol: "empty-body"}}})
			if err != nil || d.Interrupted != tc.blocked {
				t.Fatalf("blocked=%v decision=%+v err=%v", tc.blocked, d, err)
			}
			if strings.HasSuffix(tc.name, "inspection") && !hasRuleInRange(d, 942000, 942999) {
				t.Fatal("body not inspected", d)
			}
			if tc.name == "plain-text" && !hasRuleInRange(d, 920420, 920420) {
				t.Fatal("policy lifted", d)
			}
		})
	}
}

func TestGenericCorazaNamesAndWildcard(t *testing.T) {
	e, err := New([]int{1}, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, tc := range []struct {
		body, ct, name string
		lifted         bool
	}{
		{`[{"title":"1' OR 1=1-- -"}]`, "application/json", "json.0.title", true},
		{`[{}, {"title":"1' OR 1=1-- -"}]`, "application/json", "json.1.title", true},
		{`[{},{},{},{},{},{},{},{"title":"1' OR 1=1-- -"}]`, "application/json", "json.7.title", true},
		{`{"title":"1' OR 1=1-- -"}`, "application/json", "json.title", false},
		{`[{"body":"1' OR 1=1-- -"}]`, "application/json", "json.0.body", false},
		{`[{"a":{"title":"1' OR 1=1-- -"}}]`, "application/json", "json.0.a.title", false},
		{`a%5B0%5D%5Btitle%5D=1%27+OR+1%3D1--+-`, "application/x-www-form-urlencoded", "a[0][title]", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := post("/blocks", tc.ct, tc.body)
			o := engine.Options{ParanoiaLevel: 1}
			baseline, err := e.Inspect(context.Background(), r, o)
			if err != nil {
				t.Fatal(err)
			}
			pinned := false
			for _, m := range baseline.Matches {
				if m.RuleID == 942100 {
					for _, target := range m.Targets {
						if target == "ARGS:"+tc.name {
							pinned = true
						}
					}
				}
			}
			if !pinned {
				t.Fatalf("Coraza name not pinned: %s %+v", tc.name, baseline)
			}
			field := "json.*.title"
			if strings.HasPrefix(tc.name, "a[") {
				field = "a[*][title]"
			}
			o.Exclusions = []engine.Exclusion{{RuleID: 942100, Argument: field}}
			d, err := e.Inspect(context.Background(), r, o)
			if err != nil {
				t.Fatal(err)
			}
			if hasRuleInRange(d, 942100, 942100) == tc.lifted {
				t.Fatalf("wildcard lifted=%v: %+v", tc.lifted, d)
			}
			o.Exclusions = []engine.Exclusion{{RuleID: 942100, Argument: "json.0.title"}}
			d, err = e.Inspect(context.Background(), r, o)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "json.1.title" && !hasRuleInRange(d, 942100, 942100) {
				t.Fatal("saved literal broadened")
			}
		})
	}
}

func TestGenericParserFailureAndLimits(t *testing.T) {
	e, err := New([]int{1}, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, tc := range []struct {
		name, body, ct string
		rule           int
	}{
		{"malformed-json", `{"a":`, "application/json", 200002},
		{"depth", strings.Repeat("[", 1100) + "0" + strings.Repeat("]", 1100), "text/plain", 200002},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := post("/x", tc.ct, tc.body)
			d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, Exclusions: []engine.Exclusion{{RuleID: 920420, Protocol: "body-form"}}})
			if tc.name == "depth" {
				if err != engine.ErrResourceLimit || d.InspectionLimit != "json_depth" || !hasRuleInRange(d, tc.rule, tc.rule) {
					t.Fatalf("depth budget changed: %+v %v", d, err)
				}
			} else if err != nil || !d.Interrupted || !hasRuleInRange(d, tc.rule, tc.rule) {
				t.Fatalf("parser did not fail closed: %+v %v", d, err)
			}
		})
	}
}

func TestGenericBodyGrammar(t *testing.T) {
	for _, tc := range []struct{ body, processor string }{
		{"", ""}, {" \t\r\n{}", "JSON"}, {"[]", "JSON"}, {"a=", "URLENCODED"}, {"a=b&c=%C3%A9", "URLENCODED"},
	} {
		r := post("/x", "wrong", tc.body)
		ok, p := protocolVariant(r, engine.Exclusion{RuleID: 920420, Protocol: "body-form"})
		if !ok || p != tc.processor {
			t.Errorf("%q: %v %q", tc.body, ok, p)
		}
	}
	for _, body := range []string{" ", "null", "123", "true", `"hello"`, `{} {}`, `{"a":}`, "a", "a=b&", "=b", "a=b=c", "a=%xx", "a=b;c=d", "a=hello world", "a=é", "<xml/>"} {
		r := post("/x", "text/plain", body)
		if ok, _ := protocolVariant(r, engine.Exclusion{RuleID: 920420, Protocol: "body-form"}); ok {
			t.Errorf("accepted %q", body)
		}
	}
}

func TestGenericBodyFormBudget(t *testing.T) {
	r := post("/x", "text/plain", `{"a":"`+strings.Repeat("x", 128*1024-8)+`"}`)
	start := time.Now()
	ok, p := protocolVariant(r, engine.Exclusion{RuleID: 920420, Protocol: "body-form"})
	t.Logf("128-KiB sniff: bytes=%d duration=%s processor=%s", len(r.Body), time.Since(start), p)
	if !ok || p != "JSON" {
		t.Fatal(fmt.Sprint(ok, p))
	}
}
