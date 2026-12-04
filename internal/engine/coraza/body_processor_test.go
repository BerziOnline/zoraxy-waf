package coraza

import (
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/engine"
)

func TestQoSBodyProcessorParity(t *testing.T) {
	e, err := New([]int{1}, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, ct := range []string{"", "application/json", "APPLICATION/JSON; charset=utf-8", "application/jsonx", " application/json", "application/problem+json", "application/a_b+json", "application/a.b-c+jsonx", "text/json", "application/xml", "text/xmlx", "application/soap+xml", "application/a+xml", "application/x-www-form-urlencoded", " application/x-www-form-urlencodedx ", "MULTIPART/FORM-DATA; boundary=b", "multipart/form-datax", "image/jpeg", "application/octet-stream"} {
		t.Run(ct, func(t *testing.T) {
			for _, w := range e.wafs {
				tx := w.NewTransaction()
				defer tx.Close()
				tx.ProcessURI("/", "POST", "HTTP/1.1")
				tx.AddRequestHeader("Host", "app.example")
				if ct != "" {
					// net/http trims field-value whitespace before the core forwards it.
					tx.AddRequestHeader("Content-Type", strings.TrimSpace(ct))
				}
				tx.ProcessRequestHeaders()
				got := tx.(variableState).Variables().RequestBodyProcessor().Get()
				if want := engine.BodyProcessor(ct); got != want {
					t.Fatalf("real transaction=%q detector=%q", got, want)
				}
				break
			}
		})
	}
}
