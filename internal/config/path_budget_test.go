package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func budgetConfig() (Config, time.Time) {
	c := Default()
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	c.PathBudgets = []PathBudget{{ID: "template", Host: "app.example", Method: "POST", Path: "/api/{id}", URLMaxFields: 1600, BodyMaxFields: 1600, FieldOverflow: FieldOverflowPrefix, URLFieldOverflow: "prefix", UploadOversize: "prefix", CreatedAt: now}}
	return c, now
}
func TestAddressHistoryKeepsKnownFieldsWithNewerMetadata(t *testing.T) {
	raw := []byte(`{"path_budgets":[{"id":"photo","host":"app.example","method":"POST","path":"/photo","created_at":"2025-01-01T00:00:00Z","oversize_action":"prefix","future_note":"description"}]}`)
	c, err := parse(raw, false)
	if err != nil || c.PathBudgets[0].StructuredOversize != "prefix" || c.PathBudgets[0].UploadOversize != "prefix" {
		t.Fatalf("history: %v", err)
	}
	if _, err = parse(raw, true); err == nil {
		t.Fatal("active configuration accepted unknown key")
	}
	for _, strict := range []bool{false, true} {
		if _, err = parse([]byte(`{"path_budgets":[{"oversize_action":"prefix","upload_oversize":"prefix"}]}`), strict); err == nil {
			t.Fatal("ambiguous size settings accepted")
		}
	}
}

func TestAddressSizePoliciesRoundTrip(t *testing.T) {
	for _, tc := range []struct{ input, structured, upload string }{
		{`{"oversize_action":"prefix"}`, "prefix", "prefix"},
		{`{"upload_oversize":"prefix"}`, "reject", "prefix"},
	} {
		wire, err := migrateLegacy([]byte(`{"path_budgets":[` + tc.input + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		var saved Config
		if err := json.Unmarshal(wire, &saved); err != nil {
			t.Fatal(err)
		}
		p := saved.PathBudgets[0]
		c, now := budgetConfig()
		p.ID = "address"
		p.Host = "app.example"
		p.Method = "POST"
		p.Path = "/upload"
		p.CreatedAt = now
		c.PathBudgets = []PathBudget{p}
		e := c.EffectiveRequest(p.Host, "", p.Method, p.Path, now)
		if e.StructuredOversize != tc.structured || e.UploadOversize != tc.upload {
			t.Errorf("%s: structured=%s upload=%s", tc.input, e.StructuredOversize, e.UploadOversize)
		}
		b, _ := json.Marshal(p)
		if strings.Contains(string(b), "oversize_action") || !strings.Contains(string(b), "upload_oversize") {
			t.Errorf("not migrated: %s", b)
		}
	}
}
func TestPathBudgetComposition(t *testing.T) {
	c, now := budgetConfig()
	c.Hosts["app.example"] = HostOverride{Mode: ModeBlock, MaxFields: 800, URLFieldOverflow: "block", ParanoiaLevel: 2}
	c.PathBudgets = append(c.PathBudgets, PathBudget{ID: "exact", Host: "app.example", Method: "POST", Path: "/api/123", URLMaxFields: 2000, BodyMaxFields: 2000, UploadOversize: "reject", CreatedAt: now})
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := c.EffectiveRequest("APP.EXAMPLE:443", "", "POST", "/api/123", now)
	if e.MaxFields != 2000 || e.URLMaxFields != 2000 || e.PathBudgetID != "exact" || e.ParanoiaLevel != 2 || e.StructuredOversize != "reject" || e.UploadOversize != "reject" {
		t.Fatalf("exact override: %+v", e)
	}
	e = c.EffectiveRequest("app.example", "", "POST", "/api/456", now)
	if e.MaxFields != 1600 || e.URLMaxFields != 1600 || e.FieldOverflow != FieldOverflowPrefix || e.URLFieldOverflow != "prefix" || e.PathBudgetID != "template" {
		t.Fatalf("template: %+v", e)
	}
	for _, tc := range []struct{ host, route, method, path string }{{"alias.example", "app.example", "POST", "/api/456"}, {"app.example", "", "GET", "/api/456"}, {"app.example", "", "post", "/api/456"}, {"app.example", "", "POST", "/api/ordinary"}, {"app.example", "", "POST", "/api/123/child"}} {
		if e := c.EffectiveRequest(tc.host, tc.route, tc.method, tc.path, now); e.PathBudgetID != "" {
			t.Fatalf("scope broadened: %+v => %+v", tc, e)
		}
	}
	want := []FieldConfiguration{{ParanoiaLevel: 1, MaxFields: 1000}, {ParanoiaLevel: 2, MaxFields: 800}, {ParanoiaLevel: 2, MaxFields: 1600}, {ParanoiaLevel: 2, MaxFields: 2000}}
	if !reflect.DeepEqual(c.FieldConfigurations(), want) {
		t.Fatalf("path variants missing: %v", c.FieldConfigurations())
	}
	d := c.Clone()
	d.PathBudgets[0].Path = "/other"
	if c.PathBudgets[0].Path != "/api/{id}" {
		t.Fatal("clone aliases path budgets")
	}
	b, _ := json.Marshal(c)
	loaded, err := parse(b, true)
	if err != nil {
		t.Fatal(err)
	}
	if e := loaded.EffectiveRequest("app.example", "", "POST", "/api/456", now); e.PathBudgetID != "template" {
		t.Fatal(e)
	}
}
func TestPathBudgetExpiry(t *testing.T) {
	c, now := budgetConfig()
	after := now.Add(DefaultExceptionLife + time.Second)
	c.ExpiredExceptions = ExpiredDisable
	if e := c.EffectiveRequest("app.example", "", "POST", "/api/456", after); e.PathBudgetID != "" {
		t.Fatal("prefix default 365d expiry ignored", e)
	}
	c.ExpiredExceptions = ExpiredKeep
	if e := c.EffectiveRequest("app.example", "", "POST", "/api/456", after); e.PathBudgetID != "template" {
		t.Fatal("keep lost expired budget", e)
	}
	c.ExpiredExceptions = ExpiredDisable
	c.PathBudgets[0].NoExpiry = true
	if e := c.EffectiveRequest("app.example", "", "POST", "/api/456", after); e.PathBudgetID != "template" {
		t.Fatal("no_expiry ignored", e)
	}
	c.PathBudgets[0].NoExpiry = false
	c.PathBudgets[0].FieldOverflow = ""
	c.PathBudgets[0].URLFieldOverflow = ""
	c.PathBudgets[0].UploadOversize = ""
	if e := c.EffectiveRequest("app.example", "", "POST", "/api/456", after); e.PathBudgetID != "template" {
		t.Fatal("raised-only limits must not expire", e)
	}
}
func TestAddressReviewErrorNamesTheRemedy(t *testing.T) {
	c, now := budgetConfig()
	c.PathBudgets[0].ExpiresAt = now.Add(-time.Hour)
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "Choose a review date after the setting was created.") {
		t.Fatal(err)
	}
}
func TestLargeFieldLimitNamesParallelCheckMaximum(t *testing.T) {
	c := Default()
	c.MaxConcurrent = 17
	c.MaxFields = 10000
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "max_concurrent ≤ 16") {
		t.Fatal(err)
	}
}
func TestPathBudgetValidation(t *testing.T) {
	tests := map[string]func(*Config){
		"host alias":            func(c *Config) { c.PathBudgets[0].Host = "*.example" },
		"route sentinel":        func(c *Config) { c.PathBudgets[0].Host = "/" },
		"host port":             func(c *Config) { c.PathBudgets[0].Host = "app.example:443" },
		"method":                func(c *Config) { c.PathBudgets[0].Method = "post" },
		"any method":            func(c *Config) { c.PathBudgets[0].Method = "" },
		"wildcard":              func(c *Config) { c.PathBudgets[0].Path = "/api/*" },
		"query":                 func(c *Config) { c.PathBudgets[0].Path = "/api?a=b" },
		"bad placeholder":       func(c *Config) { c.PathBudgets[0].Path = "/api/{foo}" },
		"negative":              func(c *Config) { c.PathBudgets[0].BodyMaxFields = -1 },
		"too high":              func(c *Config) { c.PathBudgets[0].BodyMaxFields = 10001 },
		"different native caps": func(c *Config) { c.PathBudgets[0].URLMaxFields = 1601 },
		"action":                func(c *Config) { c.PathBudgets[0].UploadOversize = "legacy" },
		"missing id":            func(c *Config) { c.PathBudgets[0].ID = "" },
		"missing created":       func(c *Config) { c.PathBudgets[0].CreatedAt = time.Time{} },
		"expiry collision": func(c *Config) {
			c.PathBudgets[0].NoExpiry = true
			c.PathBudgets[0].ExpiresAt = c.PathBudgets[0].CreatedAt.Add(time.Hour)
		},
		"date without any address change": func(c *Config) {
			c.PathBudgets[0].BodyMaxFields = 0
			c.PathBudgets[0].URLMaxFields = 0
			c.PathBudgets[0].FieldOverflow = ""
			c.PathBudgets[0].URLFieldOverflow = ""
			c.PathBudgets[0].UploadOversize = ""
			c.PathBudgets[0].ExpiresAt = c.PathBudgets[0].CreatedAt.Add(time.Hour)
		},
		"duplicate id": func(c *Config) { p := c.PathBudgets[0]; p.Path = "/other"; c.PathBudgets = append(c.PathBudgets, p) },
		"equal specificity overlap": func(c *Config) {
			p := c.PathBudgets[0]
			p.ID = "second"
			p.Path = "/api/{id}"
			c.PathBudgets = append(c.PathBudgets, p)
		},
		"crossing overlap": func(c *Config) {
			c.PathBudgets[0].Path = "/api/{id}/123"
			p := c.PathBudgets[0]
			p.ID = "second"
			p.Path = "/api/456/{id}"
			c.PathBudgets = append(c.PathBudgets, p)
		},
		"entry cap": func(c *Config) {
			p := c.PathBudgets[0]
			for i := 0; i < 1000; i++ {
				p.ID = fmt.Sprint(i)
				p.Path = fmt.Sprintf("/x%d", i)
				c.PathBudgets = append(c.PathBudgets, p)
			}
		},
		"variants": func(c *Config) {
			p := c.PathBudgets[0]
			for i := 0; i < 8; i++ {
				p.ID = fmt.Sprint(i)
				p.Path = fmt.Sprintf("/x%d", i)
				p.URLMaxFields = 2000 + i
				p.BodyMaxFields = 2000 + i
				c.PathBudgets = append(c.PathBudgets, p)
			}
		},
		"concurrency": func(c *Config) { c.MaxConcurrent = 101 },
	}
	dueMsg := map[string]string{"variants": "Choose a field limit already in use", "equal specificity overlap": "Edit the existing setting", "different native caps": "URL and body field limits must be equal"}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			c, _ := budgetConfig()
			mutate(&c)
			if err := c.Validate(); err == nil {
				t.Fatal("invalid path policy accepted")
			} else if want := dueMsg[name]; want != "" && !strings.Contains(err.Error(), want) {
				t.Fatalf("missing remedy %q: %v", want, err)
			}
		})
	}
	c, _ := budgetConfig()
	c.PathBudgets[0].URLMaxFields = 0
	c.PathBudgets[0].BodyMaxFields = 0
	if err := c.Validate(); err != nil {
		t.Fatal("zero inherits", err)
	}
	if _, err := parse([]byte(`{"path_budgets":[{"id":"x","url_max_field":1}]}`), true); err == nil {
		t.Fatal("unknown path budget key accepted")
	}
}
func TestPathBudgetRouteVariantsAndInheritedNativeConflict(t *testing.T) {
	c, now := budgetConfig()
	c.Hosts["route.example"] = HostOverride{Mode: ModeInherit, ParanoiaLevel: 2, MaxFields: 1200}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if e := c.EffectiveRequest("app.example", "route.example", "POST", "/api/123", now); e.ParanoiaLevel != 2 || e.MaxFields != 1600 {
		t.Fatal(e)
	}
	found := false
	for _, v := range c.FieldConfigurations() {
		if v.ParanoiaLevel == 2 && v.MaxFields == 1600 {
			found = true
		}
	}
	if !found {
		t.Fatal("route inherited PL path variant missing", c.FieldConfigurations())
	}
	c.PathBudgets[0].URLMaxFields = 0
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "equal") {
		t.Fatalf("unequal inherited native limits accepted: %v", err)
	}
}
func TestLimitPolicyProgrammaticCompatibility(t *testing.T) {
	c := Default()
	c.URLFieldOverflow = ""
	c.StructuredOversize = ""
	c.UploadOversize = ""
	c.FieldOverflow = FieldOverflowPrefix
	c.Hosts["app.example"] = HostOverride{Mode: ModeLearn, FieldOverflow: FieldOverflowBlock}
	e := c.Effective("app.example", "")
	if e.URLFieldOverflow != "block" || e.StructuredOversize != "legacy" || e.UploadOversize != "legacy" {
		t.Fatalf("empty programmatic policy lost old meaning: %+v", e)
	}
}
