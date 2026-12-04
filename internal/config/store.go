package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"zoraxy-waf-plugin/internal/pathscope"
)

// Save validates c and replaces path atomically: write a 0600 temporary file
// in the same directory, fsync, rename, fsync the directory. On any error the
// previous file is left untouched.
func Save(path string, c Config) error {
	// Only this slice is mutated below; do not normalise unrelated fields
	// (for example nil alert sinks) while applying an expiry default.
	c = WithPathSyntax(c)
	c.PathBudgets = append([]PathBudget{}, c.PathBudgets...)
	c.defaultPathBudgetExpiries()
	if err := c.Validate(); err != nil {
		return fmt.Errorf("refusing to persist invalid config: %w", err)
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// WithPathSyntax marks only newly persisted interior patterns. Old snapshots
// lacking the marker retain their historical never-matching/dropped behavior.
func WithPathSyntax(c Config) Config {
	c.Exceptions = append([]Exception{}, c.Exceptions...)
	for i, e := range c.Exceptions {
		if pathscope.Valid(e.Path) && strings.Contains(strings.TrimSuffix(e.Path, "*"), "*") {
			c.Exceptions[i].PathSyntax = 2
		}
	}
	return c
}

// Load reads and validates a config file. Fields missing from the file take
// their defaults. A missing file returns an error wrapping os.ErrNotExist.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	c, err := parse(data, true)
	if err != nil {
		return Config{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return c, nil
}

// parse reads a configuration the way it was written by any earlier
// version: defaults for missing fields, values above today's caps lowered,
// and entries an earlier version accepted but that could never match
// (bracketed IPv6 keys, a "*" inside an exception path) made to fit.
// strict refuses unknown fields (config.json); history snapshots are lenient.
func parse(data []byte, strict bool) (Config, error) {
	data, err := migrateLegacy(data)
	if err != nil {
		return Config{}, err
	}
	c := Default()
	// Persisted files use old defaults for absent old fields, independently of
	// stricter fresh-install defaults. New explicit keys still win below.
	c.MaxBodyKB = 64
	c.FieldOverflow = FieldOverflowPrefix
	c.URLFieldOverflow = ""
	c.StructuredOversize = OversizeLegacy
	c.UploadOversize = OversizeLegacy
	var limitKeys struct {
		URL   *string `json:"url_field_overflow"`
		Hosts map[string]struct {
			URL *string `json:"url_field_overflow"`
		} `json:"hosts"`
	}
	_ = json.Unmarshal(data, &limitKeys)
	// A file from before the setting existed keeps what it did then: an
	// expired exception stops applying. Only a fresh install starts with
	// the new default.
	var before struct {
		ExpiredExceptions *string `json:"expired_exceptions"`
	}
	if json.Unmarshal(data, &before) == nil && before.ExpiredExceptions == nil {
		c.ExpiredExceptions = ExpiredDisable
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(&c); err != nil {
		return Config{}, err
	}
	for i := range c.Exceptions {
		// Unpublished legacy variant: load locally, never accept old wire syntax.
		if c.Exceptions[i].Protocol == "media-type" {
			c.Exceptions[i].Protocol = "body-form"
			c.Exceptions[i].MediaType = ""
		}
	}
	if limitKeys.URL == nil {
		// Previously a host's body action also controlled its URL action. Pin
		// each old effective action, including hosts overriding the global one.
		c.URLFieldOverflow = legacyURLAction(c.FieldOverflow)
		for key, h := range c.Hosts {
			if limitKeys.Hosts[key].URL == nil {
				body := h.FieldOverflow
				if body == "" {
					body = c.FieldOverflow
				}
				h.URLFieldOverflow = legacyURLAction(body)
				c.Hosts[key] = h
			}
		}
	}
	c.defaultPathBudgetExpiries()
	if c.Hosts == nil {
		c.Hosts = map[string]HostOverride{}
	}
	if c.InvertFailureHosts == nil {
		c.InvertFailureHosts = []string{}
	}
	if c.Exceptions == nil {
		c.Exceptions = []Exception{}
	}
	// Body limits and timeouts above today's caps were valid before: lower
	// them instead of refusing the whole configuration (which would switch
	// inspection off).
	c.MaxBodyKB = min(c.MaxBodyKB, MaxBodyKBLimit)
	c.BodyTimeoutMS = min(c.BodyTimeoutMS, MaxTimeoutMS)
	for k, h := range c.Hosts {
		h.MaxBodyKB = min(h.MaxBodyKB, MaxBodyKBLimit)
		h.BodyTimeoutMS = min(h.BodyTimeoutMS, MaxTimeoutMS)
		c.Hosts[k] = h
	}
	unbracket := func(k string) string {
		if strings.HasPrefix(k, "[") && strings.HasSuffix(k, "]") {
			return k[1 : len(k)-1]
		}
		return k
	}
	for k, h := range c.Hosts {
		if u := unbracket(k); u != k {
			delete(c.Hosts, k)
			c.Hosts[u] = h
		}
	}
	for i, k := range c.InvertFailureHosts {
		c.InvertFailureHosts[i] = unbracket(k)
	}
	kept := c.Exceptions[:0]
	for _, e := range c.Exceptions {
		e.Host = unbracket(e.Host)
		if (e.PathSyntax != 2 || !pathscope.Valid(e.Path)) && strings.Contains(strings.TrimSuffix(e.Path, "*"), "*") {
			log.Printf("exception %s for %s%s dropped: a * inside the path never matched", e.ID, e.Host, e.Path)
			continue
		}
		kept = append(kept, e)
	}
	c.Exceptions = kept
	return c, nil
}
