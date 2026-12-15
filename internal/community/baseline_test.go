package community

import (
	"testing"

	"zoraxy-waf-plugin/internal/profiles"
)

// A catalogue entry at or below the bundled version never downgrades the bundled
// profile: it is accepted with the rest of the catalogue (it may still serve older
// plugin builds) but offers nothing to this build, so nothing can be applied from it.
func TestCatalogueCannotDowngradeBundledProfileOnFirstFetch(t *testing.T) {
	bundled, _ := profiles.Get(catSample().Profiles[0].ID)
	for _, version := range []int{bundled.Version - 1, bundled.Version} {
		v, key, _ := catalogueTest(t)
		c := catSample()
		c.Profiles[0].Version = version
		got, err := verifyCat(v, key, c)
		if err != nil || len(got.Profiles) != 1 {
			t.Fatalf("v%d: %v", version, err)
		}
		if _, ok := OfferedProfile(got.Profiles[0]); ok {
			t.Fatalf("bundled profile offered as v%d", version)
		}
	}
}
