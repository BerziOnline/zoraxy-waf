package config

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestFieldPolicyValidation(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		valid bool
	}{
		{`{"max_fields":2500,"field_overflow":"prefix_notify"}`, true},
		{`{"max_fields":1,"field_overflow":"block_notify"}`, true},
		{`{"max_fields":10000}`, true}, {`{"max_fields":0}`, false},
		{`{"max_fields":-1}`, false}, {`{"max_fields":10001}`, false},
		{`{"field_overflow":"typo"}`, false}, {`{"field_overflow":"full_inspect"}`, false},
		{`{"hosts":{"a.example":{"mode":"inherit","max_fields":-2}}}`, false},
		{`{"hosts":{"a.example":{"mode":"inherit","field_overflow":"full_inspect"}}}`, false},
		{`{"max_fields":10000,"max_concurrent":17}`, false},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			c := Default()
			if err := json.Unmarshal([]byte(tc.raw), &c); err != nil {
				t.Fatal(err)
			}
			err := c.Validate()
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v: %v", tc.valid, err)
			}
			if strings.Contains(tc.raw, "full_inspect") && err != nil && !strings.Contains(err.Error(), "budgets") {
				t.Fatalf("unsupported reason: %v", err)
			}
		})
	}
}

func TestFieldPolicyInheritanceAndVariants(t *testing.T) {
	c := Default()
	c.MaxFields = 2500
	c.FieldOverflow = FieldOverflowBlock
	c.Hosts["route.example"] = HostOverride{Mode: ModeInherit, MaxFields: 4800, FieldOverflow: FieldOverflowPrefix, ParanoiaLevel: 2}
	c.Hosts["own.example"] = HostOverride{Mode: ModeInherit, FieldOverflow: FieldOverflowPrefix}
	for _, tc := range []struct {
		host, route string
		limit, pl   int
		mode        string
	}{
		{"other.example", "", 2500, 1, FieldOverflowBlock},
		{"ALIAS.EXAMPLE:443", "route.example", 4800, 2, FieldOverflowPrefix},
		{"own.example", "route.example", 2500, 1, FieldOverflowPrefix},
	} {
		e := c.Effective(tc.host, tc.route)
		if e.MaxFields != tc.limit || e.FieldOverflow != tc.mode || e.ParanoiaLevel != tc.pl {
			t.Fatalf("%+v => %+v", tc, e)
		}
	}
	if len(c.FieldConfigurations()) != 2 {
		t.Fatal(c.FieldConfigurations())
	}
	for i := 0; i < MaxFieldConfigurations; i++ {
		c.Hosts[fmt.Sprintf("h%d.example", i)] = HostOverride{Mode: ModeInherit, MaxFields: 100 + i}
	}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "Use at most 8 combinations") {
		t.Fatalf("unbounded configurations: %v", err)
	}
}

func TestFieldPolicyMigrationAndRoundTrip(t *testing.T) {
	c, err := parse([]byte(`{"schema_version":1,"engine":"coraza","mode":"block","hosts":{"app.example":{"mode":"block"}}}`), true)
	if err != nil || c.Validate() != nil {
		t.Fatalf("migration: %v / %v", err, c.Validate())
	}
	for _, host := range []string{"app.example", "other.example"} {
		e := c.Effective(host, "")
		if e.MaxFields != 1000 || e.FieldOverflow != FieldOverflowPrefix {
			t.Fatalf("migration enabled rejection: %+v", e)
		}
	}
	c.FieldOverflow = FieldOverflowBlock
	c.Hosts["app.example"] = HostOverride{Mode: ModeBlock, MaxFields: 4800, FieldOverflow: FieldOverflowPrefix}
	b, _ := json.Marshal(c)
	d, err := parse(b, true)
	if err != nil || len(Diff(c, d)) != 0 {
		t.Fatalf("round trip: %v %+v", err, Diff(c, d))
	}
}
