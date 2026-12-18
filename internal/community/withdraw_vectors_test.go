package community

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
)

// The plugin and the community service check withdrawn lines with the same
// rules: both run these vectors (community-broker/test/withdrawals.test.mjs).
func TestWithdrawalVectors(t *testing.T) {
	b, err := os.ReadFile("../../community/testdata/withdrawals.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name       string          `json:"name"`
		Valid      bool            `json:"valid"`
		Withdrawal json.RawMessage `json:"withdrawal"`
	}
	if err := json.Unmarshal(b, &vectors); err != nil || len(vectors) < 10 {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, v := range vectors {
		var w map[string]any
		json.Unmarshal(v.Withdrawal, &w)
		c := map[string]any{"schema": CatalogueSchema, "version": 1, "issued_at": now.Unix() - 10, "publishers": selfPublished("current", testKey), "profiles": []profiles.Profile{}, "withdrawn": []any{w}}
		payload, err := canonical(c)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ValidateCataloguePayload(payload, now)
		if (err == nil) != v.Valid {
			t.Errorf("%s: valid=%v, got %v", v.Name, v.Valid, err)
		}
	}
}

// The list itself: absent is fine; spelled out empty or null, over 64 entries or
// the same line twice is refused (as the community service refuses it).
func TestWithdrawnList(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := map[string]any{"service": "mattermost", "method": "POST", "path": "/api/v4/posts", "argument": "json.message", "rules": []int{942100}, "reason": "The app evaluates this field since version 9."}
	check := func(name string, list any, valid bool) {
		c := map[string]any{"schema": CatalogueSchema, "version": 1, "issued_at": now.Unix() - 10, "publishers": selfPublished("current", testKey), "profiles": []profiles.Profile{}}
		if list != "absent" {
			c["withdrawn"] = list
		}
		payload, _ := canonical(c)
		if _, err := ValidateCataloguePayload(payload, now); (err == nil) != valid {
			t.Errorf("%s: valid=%v, got %v", name, valid, err)
		}
	}
	many := make([]any, 65)
	for i := range many {
		w2 := map[string]any{}
		for k, v := range w {
			w2[k] = v
		}
		w2["rules"] = []int{942100 + i}
		many[i] = w2
	}
	check("absent", "absent", true)
	check("one line", []any{w}, true)
	check("empty", []any{}, false)
	check("null", nil, false)
	check("65 lines", many, false)
	check("the same line twice", []any{w, w}, false)
	other := map[string]any{}
	for k, v := range w {
		other[k] = v
	}
	other["reason"] = "Another reason for the same line."
	check("the same line with two reasons", []any{w, other}, false)
}

// An entry never names a CRS package, not even as an empty string.
func TestCatalogueEntryWithoutCRSPackageKey(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	entry := map[string]any{"schema_version": 1, "id": "notes-app", "name": "Notes", "version": 1, "homepage": "https://notes.example", "detect": map[string]any{"paths": []string{}}, "methods": "website", "exceptions": []any{}, "crs_plugin": ""}
	payload, _ := canonical(map[string]any{"schema": CatalogueSchema, "version": 1, "issued_at": now.Unix() - 10, "publishers": selfPublished("current", testKey), "profiles": []any{entry}})
	if _, err := ValidateCataloguePayload(payload, now); err == nil {
		t.Fatal("an empty crs_plugin key must be refused")
	}
	delete(entry, "crs_plugin")
	payload, _ = canonical(map[string]any{"schema": CatalogueSchema, "version": 1, "issued_at": now.Unix() - 10, "publishers": selfPublished("current", testKey), "profiles": []any{entry}})
	if _, err := ValidateCataloguePayload(payload, now); err != nil {
		t.Fatalf("the same entry without the key is valid: %v", err)
	}
}
