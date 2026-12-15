package admin

import (
	"regexp"
	"strings"
	"testing"
)

// The report keeps full addresses unless the admin shortens them; the help
// text says that plainly and shows no sample address a reader could take
// for a real one.
func TestShortIPsHelpIsPlain(t *testing.T) {
	b, err := web.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(b)
	i := strings.Index(html, `id="report-short-ips-help"`)
	if i < 0 {
		t.Fatal("help text missing")
	}
	help := html[i:]
	help = help[:strings.Index(help, "</p>")]
	if !strings.Contains(help, "Off: the report shows full IP addresses.") {
		t.Errorf("default not stated: %s", help)
	}
	if regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`).MatchString(help) {
		t.Errorf("no sample address: %s", help)
	}
}
