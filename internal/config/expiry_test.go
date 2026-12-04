package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Expiry of exceptions: any date, or none; what an expired exception does is
// one global setting; an existing install keeps what it did before.
// A lost date must never turn into a permanent exception, whatever the setting.
func TestExceptionWithoutDateOrFlagIsNeverInForce(t *testing.T) {
	c := Default()
	lost := Exception{RuleID: 1, Host: "a.example", Path: "/", Reason: "lost", CreatedAt: time.Now().Add(-time.Hour)}
	both := lost
	both.NoExpiry, both.ExpiresAt = true, time.Now().Add(-time.Minute)
	for _, mode := range []string{ExpiredKeep, ExpiredDisable} {
		c.ExpiredExceptions = mode
		if c.InForce(lost, time.Now()) {
			t.Fatalf("%s: an exception with neither expires_at nor no_expiry must not apply", mode)
		}
		if c.InForce(both, time.Now()) {
			t.Fatalf("%s: an exception with both expires_at and no_expiry must not apply", mode)
		}
	}
}

func TestExceptionExpiryRules(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	c := Default()
	if c.ExpiredExceptions != ExpiredKeep {
		t.Fatalf("a fresh install keeps expired exceptions in force: %q", c.ExpiredExceptions)
	}
	long := validException(now)
	long.ExpiresAt = now.Add(3 * 365 * 24 * time.Hour)
	never := validException(now)
	never.ID, never.ExpiresAt, never.NoExpiry = "never", time.Time{}, true
	c.Exceptions = []Exception{long, never}
	if err := c.Validate(); err != nil {
		t.Fatalf("three years and never must both be valid: %v", err)
	}
	both := never
	both.ExpiresAt = now.Add(time.Hour)
	neither := validException(now)
	neither.ExpiresAt = time.Time{}
	for name, e := range map[string]Exception{"never with a date": both, "no date and not never": neither} {
		d := Default()
		d.Exceptions = []Exception{e}
		if d.Validate() == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
	bad := Default()
	bad.ExpiredExceptions = "sometimes"
	if bad.Validate() == nil {
		t.Fatal("unknown expired_exceptions value must be rejected")
	}
	// A never-expiring exception is written without a date and reads back the same.
	raw, _ := json.Marshal(never)
	if strings.Contains(string(raw), "expires_at") || !strings.Contains(string(raw), `"no_expiry":true`) {
		t.Fatalf("never must be stored as no_expiry without a date: %s", raw)
	}
	var back Exception
	if err := json.Unmarshal(raw, &back); err != nil || !back.NoExpiry || !back.ExpiresAt.IsZero() {
		t.Fatalf("round trip: %+v %v", back, err)
	}

	year := now.Add(400 * 24 * time.Hour)
	if never.Expired(year) || long.Expired(year) {
		t.Fatal("never and a three-year exception are not expired after 400 days")
	}
	short := validException(now) // 24 hours
	later := now.Add(48 * time.Hour)
	if !short.Expired(later) {
		t.Fatal("precondition: expired")
	}
	keep, disable := Default(), Default()
	disable.ExpiredExceptions = ExpiredDisable
	if !keep.InForce(short, later) || disable.InForce(short, later) {
		t.Fatal("keep: an expired exception stays in force; disable: its rule applies again")
	}
	if !keep.InForce(short, now) || !disable.InForce(short, now) || !disable.InForce(never, year) {
		t.Fatal("before the date, and without one, an exception is always in force")
	}
	// Matches stays date-bound (what it always meant); the scope alone has its own name.
	if short.Matches("shop.example", "", "POST", "/search", later) || !short.Matches("shop.example", "", "POST", "/search", now) ||
		!short.MatchesScope("shop.example", "", "POST", "/search") || short.MatchesScope("shop.example", "", "GET", "/search") {
		t.Fatal("Matches is date-bound, MatchesScope is not")
	}
}

// An install from before the setting keeps its behaviour (expired = rule
// applies again), also for the snapshots in its change history.
func TestExpiredExceptionsSettingOfAnExistingInstall(t *testing.T) {
	dir := t.TempDir()
	old := Default()
	raw, _ := json.Marshal(old)
	var m map[string]json.RawMessage
	_ = json.Unmarshal(raw, &m)
	delete(m, "expired_exceptions")
	legacy, _ := json.Marshal(m)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.ExpiredExceptions != ExpiredDisable {
		t.Fatalf("an existing install must keep its behaviour, got %q", c.ExpiredExceptions)
	}
	// Saved once, the choice is explicit and survives.
	c.ExpiredExceptions = ExpiredKeep
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	if c, _ = Load(path); c.ExpiredExceptions != ExpiredKeep {
		t.Fatal("an explicit choice must survive a reload")
	}
	if s, err := parse(legacy, false); err != nil || s.ExpiredExceptions != ExpiredDisable {
		t.Fatalf("history snapshot from before the setting: %q %v", s.ExpiredExceptions, err)
	}
}
