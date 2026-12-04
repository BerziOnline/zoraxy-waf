package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAppendAfterTornLineKeepsNextRevision(t *testing.T) {
	dir := t.TempDir()
	cfg := Default()
	cfg.Revision = 1
	if err := AppendHistory(dir, HistoryEntry{Time: time.Now(), Revision: 1, Snapshot: cfg}); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, historyFile), os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString(`{"revision":2,"snapshot":`); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Revision = 3
	cfg.Mode = ModeReport
	if err := AppendHistory(dir, HistoryEntry{Time: time.Now(), Revision: 3, Snapshot: cfg}); err != nil {
		t.Fatal(err)
	}
	got, err := Snapshot(dir, 3)
	if err != nil || got.Mode != ModeReport {
		t.Fatalf("successful revision after a torn line disappeared: %v", err)
	}
	list, err := History(dir, 10)
	if err != nil || len(list) != 2 || list[0].Revision != 3 || list[1].Revision != 1 {
		t.Fatalf("wrong recoverable revisions: %+v %v", list, err)
	}
}
