package coraza

import (
	"context"
	"testing"

	"zoraxy-waf-plugin/internal/engine"
)

// The bundled WordPress package must cover the login redirect back to a
// filtered post list: its query string ("=post&...") looks like a Unix
// command to CRS at paranoia level 1. Attacks in the same argument stay
// blocked, and the package stays on its host.
func TestWordPressPackageLetsAFilteredListRedirectThrough(t *testing.T) {
	e, err := NewWithPlugins([]int{1}, 5, map[string][]string{"wordpress-rule-exclusions": {"blog.example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	inspectOn := func(host, redirect string) engine.Decision {
		r := get("/wp-login.php?redirect_to=" + q(redirect))
		r.Host = host
		d, err := e.Inspect(context.Background(), r, engine.Options{ParanoiaLevel: 1})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	back := "https://blog.example.test/wp-admin/edit.php?s&post_status=all&post_type=post&action=-1&m=0&cat=1&post_format&seo-filter&filter_action=Filter&paged=1&action2=-1"
	if d := inspectOn("other.example.test", back); !d.Interrupted {
		t.Fatalf("without the package CRS no longer flags this redirect, so the test proves nothing: %v", ruleIDs(d))
	}
	if d := inspectOn("blog.example.test", back); d.Interrupted {
		t.Errorf("login redirect to a filtered post list blocked on the WordPress host: %v", ruleIDs(d))
	}
	if d := inspectOn("blog.example.test", "1' OR 1=1-- -"); !d.Interrupted {
		t.Errorf("SQL injection in redirect_to passed on the WordPress host: %v", ruleIDs(d))
	}
}
