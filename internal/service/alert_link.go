package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"zoraxy-waf-plugin/internal/alerts"
)

// AlertLink is the plugin page address alerts link to. The page reports the
// address it was opened with (learned); the admin can pin another one
// (manual), for example the name used over a VPN. It lives in its own file,
// not in config.json: it is no policy, changes no revision, and an older
// build that rolls back simply ignores the file.
type AlertLink struct {
	Base   string `json:"base"`
	Manual bool   `json:"manual"`
}

type alertLinkStore struct {
	mu   sync.Mutex
	path string
	cur  AlertLink
}

const alertLinkFile = "alert-link.json"

func (s *Service) openAlertLink() {
	s.alertLink.path = ""
	if s.opts.DataDir != "" {
		s.alertLink.path = filepath.Join(s.opts.DataDir, alertLinkFile)
		if b, err := os.ReadFile(s.alertLink.path); err == nil && len(b) <= 4096 {
			var l AlertLink
			if json.Unmarshal(b, &l) == nil {
				if base, err := alerts.ValidLinkBase(l.Base); err == nil {
					s.alertLink.cur = AlertLink{Base: base, Manual: l.Manual && base != ""}
				}
			}
		}
	}
	if name, err := os.Hostname(); err == nil {
		s.notifier.SetInstance(name)
	}
	s.notifier.SetLinkBase(s.alertLink.cur.Base)
}

// AlertLink returns the address alerts link to.
func (s *Service) AlertLink() AlertLink {
	s.alertLink.mu.Lock()
	defer s.alertLink.mu.Unlock()
	return s.alertLink.cur
}

// LearnAlertLink records the address the page was opened with, unless the
// admin pinned one.
func (s *Service) LearnAlertLink(base string) (AlertLink, error) {
	base, err := alerts.ValidLinkBase(base)
	if err != nil || base == "" {
		return s.AlertLink(), err
	}
	s.alertLink.mu.Lock()
	defer s.alertLink.mu.Unlock()
	if s.alertLink.cur.Manual || s.alertLink.cur.Base == base {
		return s.alertLink.cur, nil
	}
	return s.saveAlertLinkLocked(AlertLink{Base: base})
}

// SetAlertLink pins an address; an empty one goes back to learning it from
// the next page visit.
func (s *Service) SetAlertLink(base string) (AlertLink, error) {
	base, err := alerts.ValidLinkBase(base)
	if err != nil {
		return s.AlertLink(), err
	}
	s.alertLink.mu.Lock()
	defer s.alertLink.mu.Unlock()
	return s.saveAlertLinkLocked(AlertLink{Base: base, Manual: base != ""})
}

func (s *Service) saveAlertLinkLocked(l AlertLink) (AlertLink, error) {
	if s.alertLink.path != "" {
		if err := writeFileAtomic(s.alertLink.path, l); err != nil {
			return s.alertLink.cur, err
		}
	}
	s.alertLink.cur = l
	s.notifier.SetLinkBase(l.Base)
	return l, nil
}

// writeFileAtomic: a fresh 0600 temp file in the same directory, synced, then
// renamed over the target and the directory synced.
func writeFileAtomic(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
