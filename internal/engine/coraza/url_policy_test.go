package coraza

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
)

func TestURLPolicyIndependentActions(t *testing.T) {
	e := fieldEngine(t, 8)
	for _, urlAction := range []string{"block", "prefix"} {
		for _, bodyAction := range []string{config.FieldOverflowBlock, config.FieldOverflowPrefix} {
			for _, kind := range []string{"url", "form", "json", "both"} {
				t.Run(urlAction+"/"+bodyAction+"/"+kind, func(t *testing.T) {
					r := fieldRequest(kind, 9, "v")
					if kind == "both" {
						r.RawURI = "/api?" + fillerForm(8, "last=v")
					}
					d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, MaxFields: 8, URLMaxFields: 8, URLFieldOverflow: urlAction, FieldOverflow: bodyAction})
					if err != nil {
						t.Fatal(err)
					}
					wantBlock := (kind == "url" || kind == "both") && urlAction == "block" || kind != "url" && bodyAction == config.FieldOverflowBlock
					if !d.FieldLimit || d.Interrupted != wantBlock {
						t.Fatalf("URL/body action leak: %+v", d)
					}
				})
			}
		}
	}
	// Prefix URL must not suppress body rejection, nor discard coverage when the
	// shared native flag is reset before the body in the SAME transaction.
	r := fieldRequest("json", 8, "v")
	r.RawURI = "/api?" + fillerForm(8, "last=v")
	original := *r
	original.Body = append([]byte(nil), r.Body...)
	d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, MaxFields: 8, URLFieldOverflow: "prefix", FieldOverflow: config.FieldOverflowBlock})
	if err != nil || d.Interrupted || !d.FieldLimit {
		t.Fatalf("URL-only prefix misreported: %+v %v", d, err)
	}
	if !reflect.DeepEqual(*r, original) {
		t.Fatal("request mutated")
	}
}
func TestURLPolicyAttackTailAndLegacyException(t *testing.T) {
	e := fieldEngine(t, 8)
	for _, kind := range []string{"url", "json", "form"} {
		r := fieldRequest(kind, 9, limitSQLi)
		d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, MaxFields: 8, URLFieldOverflow: "block", FieldOverflow: config.FieldOverflowBlock})
		if err != nil || !d.Interrupted || !d.FieldLimit {
			t.Fatalf("attack tail forwarded %s: %+v %v", kind, d, err)
		}
		d, err = e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, MaxFields: 8, URLFieldOverflow: "prefix", FieldOverflow: config.FieldOverflowPrefix})
		if err != nil || !d.FieldLimit {
			t.Fatalf("prefix lost partial %s: %+v %v", kind, d, err)
		}
		if kind != "url" && d.Interrupted {
			t.Fatalf("body tail not inspected, do not claim attack detection: %+v", d)
		}
	}
	for _, urlAction := range []string{"", "block", "prefix"} {
		r := fieldRequest("json", 9, "v")
		r.RawURI = "/api?" + fillerForm(8, "last=v")
		d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, MaxFields: 8, URLFieldOverflow: urlAction, FieldOverflow: config.FieldOverflowBlock, Exclusions: []engine.Exclusion{{RuleID: 200004}}})
		if err != nil || d.Interrupted || !d.FieldLimit {
			t.Fatalf("legacy 200004 must still lift body rule: %+v %v", d, err)
		}
	}
}
func TestURLPolicyRejectsUnsupportedIndependentCaps(t *testing.T) {
	e := fieldEngine(t, 8)
	for _, n := range []int{7, 9} {
		_, err := e.Inspect(context.Background(), fieldRequest("json", 1, "v"), engine.Options{ParanoiaLevel: 1, MaxFields: 8, URLMaxFields: n, URLFieldOverflow: "block"})
		if !errors.Is(err, engine.ErrUnsupported) {
			t.Fatalf("independent caps silently ignored: %v", err)
		}
	}
	if _, err := e.Inspect(context.Background(), fieldRequest("json", 1, "v"), engine.Options{ParanoiaLevel: 1, MaxFields: 8, URLFieldOverflow: "block_notify"}); err == nil {
		t.Fatal("invalid URL policy accepted")
	}
}
func TestURLPolicyHeadersCookiesSeparate(t *testing.T) {
	e := fieldEngine(t, 8)
	r := fieldRequest("json", 8, "v")
	r.RawURI = "/api?" + fillerForm(7, "last=v")
	for i := 0; i < 30; i++ {
		r.Header[fmt.Sprintf("X-Probe-%d", i)] = []string{"safe"}
	}
	r.Header["Cookie"] = []string{"a=v; b=v; c=v; d=v; e=v; f=v; g=v; h=v; i=v; j=v"}
	d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, MaxFields: 8, URLFieldOverflow: "block", FieldOverflow: config.FieldOverflowBlock})
	if err != nil || d.Interrupted || d.FieldLimit {
		t.Fatalf("headers/cookies consumed field limit: %+v %v", d, err)
	}
	r.Header["Cookie"] = []string{"a=" + limitSQLi}
	d, err = e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1, MaxFields: 8, URLFieldOverflow: "block", FieldOverflow: config.FieldOverflowBlock})
	if err != nil || !d.Interrupted || d.FieldLimit || !hasRuleInRange(d, 942000, 942999) {
		t.Fatalf("cookies not separately inspected: %+v %v", d, err)
	}
}
func TestURLPolicyConcurrentIsolation(t *testing.T) {
	e := fieldEngine(t, 8)
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			a := "prefix"
			if i%2 == 0 {
				a = "block"
			}
			d, err := e.Inspect(context.Background(), fieldRequest("url", 9, "v"), engine.Options{ParanoiaLevel: 1, MaxFields: 8, URLFieldOverflow: a, FieldOverflow: config.FieldOverflowBlock})
			if err != nil || !d.FieldLimit || d.Interrupted != (a == "block") {
				t.Errorf("cross-request policy leak: %+v %v", d, err)
			}
		}(i)
	}
	wg.Wait()
}
