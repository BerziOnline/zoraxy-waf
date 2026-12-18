package community

import (
	"encoding/json"
	"maps"
	"os"
	"testing"
	"time"
)

// The same vectors as the community service (catalogue-variants.test.mjs):
// each variant's keys are written exactly as given, also empty ones.
func TestCatalogueVariantGolden(t *testing.T) {
	b, err := os.ReadFile("../../community/testdata/catalogue-variants.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name     string
		Variants []map[string]any
		Valid    bool
	}
	if err = json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			var exceptions []map[string]any
			for _, variant := range v.Variants {
				e := map[string]any{"rules": []int{920420}, "method": "GET", "path": "/api/view", "argument": "", "target_class": "protocol", "reason": "Reviewed service exception."}
				maps.Copy(e, variant)
				exceptions = append(exceptions, e)
			}
			now := time.Now().Unix()
			c := map[string]any{"schema": CatalogueSchema, "version": 1, "issued_at": now - 10, "publishers": selfPublished("current", testKey), "profiles": []any{map[string]any{"schema_version": 1, "id": "mattermost", "name": "Mattermost", "version": 1, "homepage": "https://mattermost.com", "detect": map[string]any{"paths": []string{}}, "methods": "website", "exceptions": exceptions}}}
			b, err := canonical(c)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ValidateCataloguePayload(b, time.Now())
			if (err == nil) != v.Valid {
				t.Fatalf("valid=%v: %v", v.Valid, err)
			}
		})
	}
}
