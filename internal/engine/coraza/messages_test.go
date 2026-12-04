package coraza

import (
	"io/fs"
	"regexp"
	"testing"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
)

// Rule messages end up in events, alerts and reports, which never contain
// values from requests. In the pinned CRS only these messages expand a
// macro, and none of them a request value: names of parameters or headers,
// and scores. A CRS update that adds another one fails here, so a human
// checks it before it ships.
func TestRuleMessagesExpandNoRequestValues(t *testing.T) {
	known := map[string]bool{
		"HTTP Parameter Pollution (%{MATCHED_VAR_NAME})":                                                                                   true, // a parameter name
		"HTTP header is restricted by policy (%{MATCHED_VAR})":                                                                             true, // REQUEST_HEADERS_NAMES: a header name
		"Inbound Anomaly Score Exceeded (Total Score: %{TX.BLOCKING_INBOUND_ANOMALY_SCORE})":                                               true,
		"Inbound Anomaly Score Exceeded in phase 1 (Total Score: %{TX.BLOCKING_INBOUND_ANOMALY_SCORE})":                                    true,
		"Sampling: Disable the rule engine based on sampling_percentage %{TX.sampling_percentage} and random number %{TX.sampling_rnd100}": true,
	}
	msg := regexp.MustCompile(`msg:'([^']*%\{[^']*)'`)
	files, err := fs.Glob(coreruleset.FS, "@owasp_crs/REQUEST-*.conf")
	if err != nil || len(files) == 0 {
		t.Fatalf("no CRS files: %v", err)
	}
	for _, f := range files {
		b, err := fs.ReadFile(coreruleset.FS, f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range msg.FindAllSubmatch(b, -1) {
			if !known[string(m[1])] {
				t.Errorf("%s: rule message with a macro not checked yet: %q", f, m[1])
			}
		}
	}
}
