package history

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestQuietRecoveryFlushIsDurableAndDoesNotRepeat(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "history.json")
	old := []byte("{broken")
	if err := os.WriteFile(p, old, 0600); err != nil {
		t.Fatal(err)
	}
	s := New(dir, time.Now)
	name := s.Summary(time.UTC).RecoveredFile
	if name == "" {
		t.Fatal("missing recovery reference")
	}
	kept, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || string(kept) != string(old) {
		t.Fatalf("wrong recovery bytes: %q %v", kept, err)
	}
	// A clean shutdown with no traffic must persist the empty replacement and warning.
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s2 := New(dir, time.Now)
	if got := s2.Summary(time.UTC).RecoveredFile; got != name {
		t.Fatalf("restart made a new recovery copy: %s != %s", got, name)
	}
	files, err := filepath.Glob(p + ".unreadable-*")
	if err != nil || len(files) != 1 {
		t.Fatalf("duplicate recovery copies: %v %v", files, err)
	}
	tmp, err := filepath.Glob(p + ".tmp*")
	if err != nil || len(tmp) != 0 {
		t.Fatalf("leftover temporary files: %v %v", tmp, err)
	}
}
