package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestLegacyProtocolPrefixRoundTrip(t *testing.T) {
	for _, rule := range []int{920180, 920420} {
		c := Default()
		original := Exception{ID: "legacy", Host: "app.example", Method: "GET", Path: "/api/*", RuleID: rule, Reason: "Existing local exception", CreatedAt: time.Now().UTC(), NoExpiry: true}
		c.Exceptions = []Exception{original}
		// Write a pre-upgrade snapshot directly, not through the current validator.
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "config.json")
		if err = os.WriteFile(file, b, 0600); err != nil {
			t.Fatal(err)
		}
		got, err := Load(file)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Exceptions) != 1 || !reflect.DeepEqual(got.Exceptions[0], original) {
			t.Fatalf("legacy exception changed: %+v", got.Exceptions)
		}
		for _, path := range []string{"/api/", "/api/a/b", "/api/../x", "/api/%2F"} {
			if !got.Exceptions[0].MatchesScope("app.example", "", "GET", path) {
				t.Errorf("legacy no longer matches %s", path)
			}
		}
		if got.Exceptions[0].MatchesScope("other.example", "", "GET", "/api/x") || got.Exceptions[0].MatchesScope("app.example", "", "POST", "/api/x") || got.Exceptions[0].MatchesScope("app.example", "", "GET", "/other") {
			t.Fatal("scope widened")
		}
		if err = Save(file, got); err != nil {
			t.Fatal(err)
		}
		again, err := Load(file)
		if err != nil || !reflect.DeepEqual(again.Exceptions, got.Exceptions) {
			t.Fatalf("resave changed legacy: %+v %v", again.Exceptions, err)
		}
	}
}
