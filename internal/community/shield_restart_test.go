package community

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Regression: a manual exception for an unrecognised app becomes a local-only
// entry with an empty proposal. Its nil rule list was written as JSON null,
// which the strict reader rejects, so the next start disabled Community.
func TestShieldLocalOnlyEntrySurvivesRestart(t *testing.T) {
	q, server, path := queueTest(t, nil)
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	if err := q.Reconcile([]ShieldCandidate{{ID: "local", Revision: "r1", Reason: "App not recognised", Services: []string{"immich"}}}); err != nil {
		t.Fatal(err)
	}
	if err := q.SetOptIn(false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(path), "shield-state.json"))
	if err != nil || bytes.Contains(b, []byte("null")) {
		t.Fatalf("ledger contains null: %s (%v)", b, err)
	}
	q.Close()
	next, err := OpenQueue(path, server.URL+"/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.StartShield(); err != nil {
		t.Fatalf("restart: %v", err)
	}
	enabled, entries := next.ShieldStatus()
	if enabled || len(entries) != 1 || entries[0].Reason != "App not recognised" {
		t.Fatalf("enabled=%v entries=%+v", enabled, entries)
	}
}

func TestShieldReadsLegacyNullRules(t *testing.T) {
	q, server, path := queueTest(t, nil)
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	if err := q.Reconcile([]ShieldCandidate{{ID: "local", Revision: "r1", Reason: "App not recognised"}}); err != nil {
		t.Fatal(err)
	}
	q.Close()
	ledger := filepath.Join(filepath.Dir(path), "shield-state.json")
	b, _ := os.ReadFile(ledger)
	legacy := bytes.ReplaceAll(b, []byte(`"rules":[]`), []byte(`"rules":null`))
	if bytes.Equal(legacy, b) {
		t.Fatal("fixture did not contain an empty rule list")
	}
	if err := os.WriteFile(ledger, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	next, err := OpenQueue(path, server.URL+"/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.StartShield(); err != nil {
		t.Fatalf("legacy ledger: %v", err)
	}
}
