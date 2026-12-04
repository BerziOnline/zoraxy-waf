package community

import "testing"

func TestCatalogueCannotDowngradeBundledProfileOnFirstFetch(t *testing.T) {
	v, key, _ := catalogueTest(t)
	c := catSample()
	c.Profiles[0].Version = 2
	if _, err := verifyCat(v, key, c); err != ErrRollback {
		t.Fatalf("bundled v3 was downgraded on first fetch: %v", err)
	}
	c.Profiles[0].Version = 3
	if _, err := verifyCat(v, key, c); err != ErrRollback {
		t.Fatalf("bundled version reused for different content: %v", err)
	}
}
