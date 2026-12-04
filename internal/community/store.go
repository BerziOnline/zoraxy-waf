package community

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

var ErrStore = errors.New("community state unavailable")

type diskStore struct {
	path string
	lock *os.File
}

// Use a dedicated, trusted directory. The lifetime advisory lock also excludes
// other processes. Atomic replacement and fsync protect state across restarts.
func openStore(path string) (*diskStore, error) {
	if !filepath.IsAbs(path) {
		return nil, ErrStore
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, ErrStore
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, ErrStore
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, ErrStore
	}
	return &diskStore{path: path, lock: f}, nil
}
func (s *diskStore) close() error { return s.lock.Close() }
func (s *diskStore) read(max int) ([]byte, error) {
	f, err := os.OpenFile(s.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrStore
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > int64(max) {
		return nil, ErrStore
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil || len(b) > max {
		return nil, ErrStore
	}
	return b, nil
}
func (s *diskStore) write(value any, max int) error {
	b, err := canonical(value)
	if err != nil || len(b) > max {
		return ErrStore
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".community-")
	if err != nil {
		return ErrStore
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err != nil || ce != nil {
		return ErrStore
	}
	if os.Rename(name, s.path) != nil {
		return ErrStore
	}
	d, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return ErrStore
	}
	defer d.Close()
	if d.Sync() != nil {
		return ErrStore
	}
	return nil
}
