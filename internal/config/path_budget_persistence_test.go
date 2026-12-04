package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPathBudgetSaveDefaultsWithoutMutation(t *testing.T) {
	c, now := budgetConfig()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	if !c.PathBudgets[0].ExpiresAt.IsZero() {
		t.Fatal("Save mutated caller's slice")
	}
	d, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !d.PathBudgets[0].ExpiresAt.Equal(now.Add(DefaultExceptionLife)) {
		t.Fatal("default expiry not persisted", d.PathBudgets)
	}
	if d.PathBudgets[0].Expired(now.Add(DefaultExceptionLife-time.Nanosecond)) || !d.PathBudgets[0].Expired(now.Add(DefaultExceptionLife)) {
		t.Fatal("expiry boundary")
	}
}
func TestLimitPolicyLoadExplicitDecoupledActions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	raw := `{"url_field_overflow":"prefix","structured_oversize":"reject","upload_oversize":"reject","hosts":{"app.example":{"mode":"learn","field_overflow":"block_notify","structured_oversize":"prefix"}}}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	e := c.Effective("app.example", "")
	if e.URLFieldOverflow != "prefix" || e.FieldOverflow != FieldOverflowBlock || e.StructuredOversize != "prefix" || e.UploadOversize != "reject" || e.Mode != ModeLearn {
		t.Fatalf("explicit new policy got remigrated: %+v", e)
	}
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	d, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(Diff(c, d)) != 0 {
		t.Fatalf("migration isn't idempotent: %+v", Diff(c, d))
	}
}
func TestPathBudgetPrecedenceAndNormalizerIdentity(t *testing.T) {
	c, now := budgetConfig()
	c.PathBudgets = append(c.PathBudgets, PathBudget{ID: "specific", Host: "app.example", Method: "POST", Path: "/api/123", URLMaxFields: 1800, BodyMaxFields: 1800, CreatedAt: now})
	for _, path := range []string{"/api/123", "/api/123?ignored=yes"} {
		if e := c.EffectiveRequest("app.example", "", "POST", path, now); e.PathBudgetID != "specific" {
			t.Fatal("exact did not precede template", e)
		}
	}
	for _, path := range []string{"/api/1234567890abcdef", "/api/550e8400-e29b-41d4-a716-446655440000", "/api/Abcdefghij0123456789Z"} {
		if e := c.EffectiveRequest("app.example", "", "POST", path, now); e.PathBudgetID != "template" {
			t.Fatal("shared ID classes not used", path, e)
		}
	}
	for _, path := range []string{"/api/%31%32%33", "/api/ordinary", "/api/123/", "/api/{id}", "/api/.."} {
		if e := c.EffectiveRequest("app.example", "", "POST", path, now); e.PathBudgetID != "" {
			t.Fatal("template broadened", path, e)
		}
	}
	// More-specific template wins regardless of declaration order.
	c.PathBudgets[0].Path = "/api/{id}/{id}"
	c.PathBudgets[1].Path = "/api/123/{id}"
	for i := 0; i < 2; i++ {
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		if e := c.EffectiveRequest("app.example", "", "POST", "/api/123/456", now); e.PathBudgetID != "specific" {
			t.Fatal(e)
		}
		c.PathBudgets[0], c.PathBudgets[1] = c.PathBudgets[1], c.PathBudgets[0]
	}
}
