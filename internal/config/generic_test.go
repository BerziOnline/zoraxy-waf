package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestGenericLoadLegacyMedia(t *testing.T) {
	c := Default()
	e := validException(time.Now().UTC())
	e.RuleID = 920420
	e.Argument = ""
	e.Method = "POST"
	e.Path = "/api/view"
	e.Protocol = "media-type"
	e.MediaType = "text/plain"
	literal := validException(time.Now().UTC())
	literal.ID = "literal"
	literal.Argument = "json.0.title"
	c.Exceptions = []Exception{e, literal}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Exceptions[0].Protocol != "body-form" || got.Exceptions[0].MediaType != "" {
		t.Fatal("legacy not migrated")
	}
	if !reflect.DeepEqual(got.Exceptions[1], literal) {
		t.Fatal("literal exception changed")
	}
}

// Explicitly opt-in local evidence; no private fixture belongs in the repository.
func TestGenericLoadPrivateSnapshot(t *testing.T) {
	path := os.Getenv("WAF_GENERIC_CONFIG")
	if path == "" {
		t.Skip("private snapshot not provided")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var source struct {
		Exceptions []Exception `json:"exceptions"`
	}
	if err = json.Unmarshal(raw, &source); err != nil {
		t.Fatal(err)
	}
	for _, e := range source.Exceptions {
		if e.Protocol == "media-type" {
			t.Fatal("snapshot unexpectedly contains media-type")
		}
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal("snapshot load failed (details suppressed)")
	}
	if !reflect.DeepEqual(got.Exceptions, source.Exceptions) {
		t.Fatal("snapshot exceptions changed")
	}
	t.Logf("snapshot loaded: exceptions=%d; legacy media variants=0; exceptions unchanged", len(got.Exceptions))
}
