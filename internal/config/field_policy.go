package config

import (
	"fmt"
	"sort"
)

const (
	FieldOverflowBlock     = "block_notify"
	FieldOverflowPrefix    = "prefix_notify"
	MaxFieldsLimit         = 10000
	MaxFieldConfigurations = 8
	// Bound expanded argument work in flight. Legacy 1000-field configurations
	// retain their existing concurrency limits; increases require this budget.
	MaxExpandedFieldSlots = 160000
)

// FieldConfiguration is a compiled engine key. The action is transaction-local
// and does not multiply the number of compiled rule sets.
type FieldConfiguration struct {
	ParanoiaLevel int
	MaxFields     int
}

func validateFieldPolicy(limit int, mode string, inherit bool) error {
	if limit < 0 || limit > MaxFieldsLimit || !inherit && limit == 0 {
		return fmt.Errorf("max_fields must be 1-%d (host 0 inherits)", MaxFieldsLimit)
	}
	if mode == "full_inspect" {
		return fmt.Errorf("full_inspect is unsupported: complete body capture and interruptible time/hard memory budgets are unavailable; use bounded max_fields with block_notify or prefix_notify")
	}
	if mode != FieldOverflowBlock && mode != FieldOverflowPrefix && !(inherit && mode == "") {
		return fmt.Errorf("field_overflow must be block_notify or prefix_notify (host empty inherits)")
	}
	return nil
}

func (c Config) validateFieldPolicies() error {
	if err := validateLimitActions(c.URLFieldOverflow, c.StructuredOversize, c.UploadOversize); err != nil {
		return err
	}
	if err := c.validatePathBudgets(); err != nil {
		return err
	}
	if err := validateFieldPolicy(c.MaxFields, c.FieldOverflow, false); err != nil {
		return err
	}
	for host, h := range c.Hosts {
		if err := validateLimitActions(h.URLFieldOverflow, h.StructuredOversize, h.UploadOversize); err != nil {
			return fmt.Errorf("host %q: %w", host, err)
		}
		if err := validateFieldPolicy(h.MaxFields, h.FieldOverflow, true); err != nil {
			return fmt.Errorf("host %q: %w", host, err)
		}
	}
	variants := c.FieldConfigurations()
	if len(variants) > MaxFieldConfigurations {
		return fmt.Errorf("Use at most %d combinations of inspection strictness and field limit (paranoia_level, max_fields). Choose a field limit already in use.", MaxFieldConfigurations)
	}
	for _, v := range variants {
		if v.MaxFields > FieldLimit && int64(v.MaxFields)*int64(c.MaxConcurrent) > MaxExpandedFieldSlots {
			return fmt.Errorf("This field limit needs fewer parallel checks (max_concurrent ≤ %d). Choose a lower field limit.", MaxExpandedFieldSlots/v.MaxFields)
		}
	}
	return nil
}

// FieldConfigurations returns only pairs actually referenced, not a cross
// product. Sorted to make snapshot compilation deterministic.
func (c Config) FieldConfigurations() []FieldConfiguration {
	set := map[FieldConfiguration]bool{{c.Coraza.ParanoiaLevel, c.MaxFields}: true}
	for _, h := range c.Hosts {
		set[c.hostFieldConfiguration(h)] = true
	}
	for _, p := range c.PathBudgets {
		for _, base := range c.pathFieldBases(p.Host) {
			if p.BodyMaxFields != 0 {
				base.MaxFields = p.BodyMaxFields
			}
			set[base] = true
		}
	}
	out := make([]FieldConfiguration, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ParanoiaLevel != out[j].ParanoiaLevel {
			return out[i].ParanoiaLevel < out[j].ParanoiaLevel
		}
		return out[i].MaxFields < out[j].MaxFields
	})
	return out
}
