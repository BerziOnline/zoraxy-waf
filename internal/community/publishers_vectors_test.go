package community

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// The same vectors as the community service (publishers.test.mjs): the shape
// of the publisher list a catalogue carries.
func TestPublisherListGolden(t *testing.T) {
	b, err := os.ReadFile("../../community/testdata/publishers.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name       string
		Publishers json.RawMessage
		Valid      bool
	}
	if err = json.Unmarshal(b, &vectors); err != nil || len(vectors) < 15 {
		t.Fatal("vectors", err)
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			now := time.Now().Unix()
			payload, err := canonical(map[string]any{"schema": CatalogueSchema, "version": 1, "issued_at": now - 10, "profiles": []any{}, "publishers": v.Publishers})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = ValidateCataloguePayload(payload, time.Now()); (err == nil) != v.Valid {
				t.Fatalf("valid=%v, got %v", v.Valid, err)
			}
		})
	}
}
