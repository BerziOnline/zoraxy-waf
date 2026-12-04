package coraza

import (
	"testing"
	"zoraxy-waf-plugin/internal/engine"
)

func TestProtocolVariantAmbiguousFraming(t *testing.T) {
	x := engine.Exclusion{RuleID: 920180, Protocol: "empty-body"}
	for name, r := range map[string]engine.Request{
		"transfer":        {Header: map[string][]string{"Transfer-Encoding": {"chunked"}}},
		"two lengths":     {Header: map[string][]string{"Content-Length": {"0", "0"}}},
		"case duplicate":  {Header: map[string][]string{"Content-Length": {"0"}, "content-length": {"0"}}},
		"invalid length":  {Header: map[string][]string{"Content-Length": {"zero"}}},
		"positive length": {Header: map[string][]string{"Content-Length": {"5"}}},
		"truncated":       {BodyTruncated: true},
	} {
		t.Run(name, func(t *testing.T) {
			if ok, _ := protocolVariant(&r, x); ok {
				t.Fatal("removed framing rule")
			}
		})
	}
	x = engine.Exclusion{RuleID: 920420, Protocol: "body-form"}
	for _, header := range []map[string][]string{
		{"Content-Type": {"application/csp-report", "application/csp-report"}},
		{"Content-Type": {"application/csp-report"}, "content-type": {"application/csp-report"}},
		{"Content-Length": {"0"}, "Transfer-Encoding": {"chunked"}},
		{"Content-Length": {"1"}},
		{"Transfer-Encoding": {"gzip"}},
	} {
		if ok, _ := protocolVariant(&engine.Request{Header: header}, x); ok {
			t.Fatal("accepted ambiguous media type")
		}
	}
}
