package coraza

import (
	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"io/fs"
	"strings"
	"testing"
)

func TestRuleFacts(t *testing.T) {
	facts, err := RuleFacts()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int{920180, 920420, 930120, 932125, 932230, 932235, 932250, 932340, 932370, 932380, 933210, 942100, 942151, 942220} {
		f, ok := facts[id]
		if !ok || f.Message == "" || f.Severity == "" || f.Paranoia < 1 || f.Family == "" || f.CAPEC == 0 || f.Version != CRSVersion {
			t.Fatalf("%d: %+v", id, f)
		}
		b, err := fs.ReadFile(coreruleset.FS, "@owasp_crs/"+f.File)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(strings.TrimSpace(strings.Split(string(b), "\n")[f.Line-1]), "SecRule ") {
			t.Fatal("wrong rule line", f)
		}
	}
	if facts[942100].CAPEC != 66 || facts[930120].CAPEC != 126 {
		t.Fatal("CAPEC must be final tag number")
	}
	if facts[200002].Message == "" {
		t.Fatal("parser rules missing")
	}
}
