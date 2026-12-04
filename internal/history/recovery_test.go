package history

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRecoveryDoesNotOverwriteEarlierCopy(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1794571200, 0)
	p := filepath.Join(dir, "history.json")
	earlier := p + ".unreadable-1794571200"
	if err := os.WriteFile(earlier, []byte("earlier evidence"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	s := New(dir, func() time.Time { return now })
	s.Record("allowed")
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if s.Summary(time.UTC).RecoveredFile == "" || New(dir, time.Now).Summary(time.UTC).RecoveredFile == "" {
		t.Fatal("loss of earlier totals must remain visible after restart")
	}
	got, err := os.ReadFile(earlier)
	if err != nil || string(got) != "earlier evidence" {
		t.Fatalf("previous recovery copy overwritten: %q %v", got, err)
	}
}

func TestReadFailureDoesNotBecomeFreshHistory(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "history.json")
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	s := New(dir, time.Now)
	if s.Summary(time.UTC).StorageError == "" {
		t.Fatal("read failure must be visible before first flush")
	}
	s.Record("allowed")
	if err := s.Flush(); err == nil {
		t.Fatal("unreadable source must refuse a fresh persisted history")
	}
	if _, err := os.Stat(p + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("must not even stage an overwrite after a read failure: %v", err)
	}
}

func TestRecoveryFailureKeepsOriginalAfterPermissionsReturn(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("run as a non-root user to exercise permissions")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "history.json")
	original := []byte("{broken and irreplaceable")
	if err := os.WriteFile(p, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	s := New(dir, time.Now)
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s.Record("allowed")
	if err := s.Flush(); err == nil {
		t.Fatal("must not overwrite after failed preservation, even when permissions recover")
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != string(original) {
		t.Fatalf("lost original history: %q %v", got, err)
	}
}
