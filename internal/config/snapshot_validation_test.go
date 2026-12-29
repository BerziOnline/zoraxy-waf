package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Going back to an old revision reads its snapshot like config.json:
// fields added since take defaults, values above today's caps are lowered.
func TestSnapshotOfAnOldVersionPassesValidation(t *testing.T) {
	dir := t.TempDir()
	c := Default()
	b, _ := json.Marshal(c)
	var m map[string]any
	json.Unmarshal(b, &m)
	delete(m, "gc_target") // a field an older version did not write
	m["max_body_kb"] = 512 // valid before the cap was lowered
	snap, _ := json.Marshal(m)
	line, _ := json.Marshal(map[string]any{"time": time.Now(), "revision": 7, "changes": []any{}, "snapshot": json.RawMessage(snap)})
	os.WriteFile(filepath.Join(dir, historyFile), append(line, '\n'), 0o600)
	got, err := Snapshot(dir, 7)
	if err != nil {
		t.Fatal(err)
	}
	if got.GCTarget != Default().GCTarget || got.MaxBodyKB != MaxBodyKBLimit {
		t.Fatalf("defaults and caps: gc=%d body=%d", got.GCTarget, got.MaxBodyKB)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("an old snapshot must be valid today: %v", err)
	}
	if _, err := Snapshot(dir, 8); !errors.Is(err, ErrNotInHistory) {
		t.Fatalf("missing revision: %v", err)
	}
}

// Entries an earlier version accepted but that never matched: bracketed
// IPv6 keys become plain, an exception with a * inside the path is dropped
// instead of switching inspection off.
func TestLoadFitsEntriesThatNeverMatched(t *testing.T) {
	c := Default()
	now := time.Now().UTC()
	c.Exceptions = []Exception{
		{ID: "ok", RuleID: 942100, Host: "[2001:db8::1]", Path: "/api/*", Reason: "test", CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "never", RuleID: 942100, Host: "app.example", Path: "/api/*/upload", Reason: "test", CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
	}
	b, _ := json.Marshal(c)
	s := strings.Replace(string(b), `"hosts":{}`, `"hosts":{"[2001:db8::1]":{"mode":"block"}}`, 1)
	path := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(path, []byte(s), 0o600)
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Hosts["2001:db8::1"]; !ok || len(got.Exceptions) != 1 || got.Exceptions[0].Host != "2001:db8::1" {
		t.Fatalf("hosts %v exceptions %+v", got.Hosts, got.Exceptions)
	}
	if ValidKey("[2001:db8::1]") {
		t.Fatal("bracketed keys never match CanonicalHost and must be refused")
	}
	for host, want := range map[string]string{
		"[2001:DB8::1]:443": "2001:db8::1", "[2001:db8::1]": "2001:db8::1",
		"App.Example": "app.example", "app.example:8443": "app.example", "app.example:1:2": "app.example", "app.example:[": "app.example",
		"app.example::1": "app.example", "db::1": "db", "2001:db8::1": "2001", "app.example.": "app.example.", " app.example": " app.example",
		"[app.example]:443": "[app.example]", "[app.example]": "[app.example]", "[192.0.2.1]:443": "[192.0.2.1]", "192.0.2.1:443": "192.0.2.1", "[": "[", "[:": "[", "[]": "[]", ":443": "", "": "",
	} {
		// What a request is stored under must stay the same when it is read again.
		if got := RoutedHost(host); got != want || CanonicalHost(got) != want || RoutedHost(want) != want && want != "2001:db8::1" {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
	}
	if CanonicalHost("2001:DB8::1") != "2001:db8::1" || CanonicalHost("[2001:db8::1]:443") != "2001:db8::1" || CanonicalHost("App.Example:443") != "app.example" {
		t.Error("stored names")
	}
	bad := got.Exceptions[0]
	bad.Path = "/a/x*/b"
	if bad.validate() == nil {
		t.Fatal("a * inside the path must be refused on save")
	}
	var v ValidationError
	if err := (Config{}).Validate(); !errors.As(err, &v) {
		t.Fatalf("validation errors must be recognisable: %T", err)
	}
}
