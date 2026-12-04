package coraza

import (
	corazawaf "github.com/corazawaf/coraza/v3"
	"testing"
	"zoraxy-waf-plugin/internal/engine"
)

func TestValueSpacesIsOperatorInputNotRawValue(t *testing.T) {
	waf, err := corazawaf.NewWAF(corazawaf.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecAuditEngine Off
SecRule ARGS:q "@contains why" "id:10001,phase:1,pass,log,t:none,t:urlDecodeUni,msg:'Transformed test'"
SecRule ARGS:q "@contains why" "id:10002,phase:1,pass,log,t:none,t:urlDecodeUni,t:removeWhitespace,msg:'Transformed test'"
`))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessURI("/?q=https://a.b/c%2520why?", "GET", "HTTP/1.1")
	tx.AddRequestHeader("Host", "test.example")
	tx.ProcessRequestHeaders()
	d := shared.decide(tx, nil)
	if len(d.Matches) != 2 {
		t.Fatal("fixture must match both transformations")
	}
	for _, m := range d.Matches {
		want := m.RuleID == 10001
		if m.ValueSpaces == nil || *m.ValueSpaces != want {
			t.Fatalf("rule %d: transformed value shape wrong", m.RuleID)
		}
	}
}

func TestValueSpacesBareValueWinsMultipleMatches(t *testing.T) {
	d := inspect(t, post("/api/v4/posts", "application/json", `{"message":"https://a.b/c warum?","other":"https://a.b/c?"}`), engine.Options{})
	seenBare := false
	for _, m := range d.Matches {
		if m.RuleID == 931120 && m.ValueSpaces != nil && !*m.ValueSpaces {
			seenBare = true
		}
	}
	if !seenBare {
		t.Fatal("bare match must remain visible beside prose")
	}
}
