package limitstats

import (
	"strings"
	"testing"
)

func TestRejectInvalidRequestTargetQueryAndHostNames(t *testing.T) {
	for _, p := range []string{"/a?x=\n", "/a?x=\xff", "/a?bad=%GG", "/a?bad=%"} {
		if Normalise(p) != "" || Match("/a", p) {
			t.Errorf("invalid request target accepted: %q", p)
		}
	}
	for _, h := range []string{":", ".", "-host.example", "host-.example", "a..example", strings.Repeat("a", 64) + ".example", "APP.example"} {
		if ValidHost(h) {
			t.Errorf("invalid canonical host accepted %q", h)
		}
	}
}
