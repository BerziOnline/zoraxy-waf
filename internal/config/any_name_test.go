package config

import (
	"strings"
	"testing"
	"time"
)

func anyNameConfig(paths ...string) Config {
	now := time.Now().UTC()
	c := Default()
	c.UploadOversize, c.StructuredOversize = OversizeReject, OversizeReject
	for _, p := range paths {
		c.PathBudgets = append(c.PathBudgets, PathBudget{ID: "id-" + p, Host: "app.example", Method: "POST", Path: p, UploadOversize: OversizePrefix, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)})
	}
	return c
}

// One setting covers every app of a service; a more exact address wins.
func TestAnyNameAddressAllowsUploadsForAllNames(t *testing.T) {
	c := anyNameConfig("/photo/albums/{any}/upload", "/photo/albums/{id}/upload", "/photo/albums/billing/upload")
	c.PathBudgets[2].UploadOversize, c.PathBudgets[2].ExpiresAt = OversizeReject, time.Time{}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for path, want := range map[string]string{"/photo/albums/summer/upload": "id-/photo/albums/{any}/upload", "/photo/albums/42/upload": "id-/photo/albums/{id}/upload", "/photo/albums/billing/upload": "id-/photo/albums/billing/upload", "/photo/albums/summer/stop": "", "/photo/albums/%2e%2e/upload": ""} {
		if e := c.EffectiveRequest("app.example", "", "POST", path, now); e.PathBudgetID != want {
			t.Errorf("%s uses %q, want %q", path, e.PathBudgetID, want)
		}
	}
	if e := c.EffectiveRequest("app.example", "", "PUT", "/photo/albums/summer/upload", now); e.UploadOversize != OversizeReject {
		t.Error("another method must keep the host's limit")
	}
}

// Whatever passes unchecked in app data could hide an attack: the wide form
// exists for uploads only.
func TestAnyNameAddressIsForUploadsOnly(t *testing.T) {
	for name, change := range map[string]func(*PathBudget){
		"app data":       func(p *PathBudget) { p.StructuredOversize = OversizePrefix },
		"field limit":    func(p *PathBudget) { p.BodyMaxFields, p.URLMaxFields = 2000, 2000 },
		"field overflow": func(p *PathBudget) { p.FieldOverflow = FieldOverflowPrefix },
		"url overflow":   func(p *PathBudget) { p.URLFieldOverflow = URLFieldOverflowPrefix },
	} {
		c := anyNameConfig("/photo/albums/{any}/upload")
		change(&c.PathBudgets[0])
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "only allow large uploads") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, p := range []string{"/{any}/run", "/{any}", "/photo/{any}/{any}/upload"} {
		if c := anyNameConfig(p); c.Validate() == nil {
			t.Errorf("%s must be refused", p)
		}
	}
	if c := anyNameConfig("/photo/{any}/upload", "/photo/albums/{any}"); c.Validate() == nil {
		t.Error("two equally wide addresses that overlap must be refused")
	}
}

// An address with its own settings keeps the uploads of the wide one, with
// the wide one's review date; its own word on uploads wins.
func TestAnyNameAddressAlsoCoversAddressesWithOtherSettings(t *testing.T) {
	c := anyNameConfig("/photo/albums/{any}/upload", "/photo/albums/table/upload", "/photo/albums/strict/upload")
	now := time.Now().UTC()
	c.PathBudgets[1].UploadOversize, c.PathBudgets[1].ExpiresAt = "", time.Time{}
	c.PathBudgets[1].BodyMaxFields, c.PathBudgets[1].URLMaxFields, c.PathBudgets[1].StructuredOversize = 2000, 2000, OversizeReject
	c.PathBudgets[2].UploadOversize, c.PathBudgets[2].ExpiresAt = OversizeReject, time.Time{}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := c.EffectiveRequest("app.example", "", "POST", "/photo/albums/table/upload", now)
	if e.UploadOversize != OversizePrefix || e.MaxFields != 2000 || e.StructuredOversize != OversizeReject {
		t.Errorf("%+v", e)
	}
	if e := c.EffectiveRequest("app.example", "", "POST", "/photo/albums/strict/upload", now); e.UploadOversize != OversizeReject {
		t.Error("an explicit rejection must win")
	}
	c.ExpiredExceptions = ExpiredDisable
	if e := c.EffectiveRequest("app.example", "", "POST", "/photo/albums/table/upload", now.Add(48*time.Hour)); e.UploadOversize != OversizeReject || e.MaxFields != 2000 {
		t.Errorf("the wide setting ends on its own date: %+v", e)
	}
}
