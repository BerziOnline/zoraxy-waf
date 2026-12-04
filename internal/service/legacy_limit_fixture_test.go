package service

import (
	"testing"
	"zoraxy-waf-plugin/internal/config"
)

// These pre-policy regression scenarios intentionally exercise the old policy,
// not fresh-install defaults. All their original assertions remain unchanged.
// The separate TestLimitPolicyUpgradeKeepsLearningFileAndDecisions loads a real
// old-format file, while TestLimitPolicyFresh* asserts the new defaults.
func legacyLimitFixture(t *testing.T, s *Service) {
	t.Helper()
	if _, err := s.Apply(func(c *config.Config) error {
		c.FieldOverflow = config.FieldOverflowPrefix
		c.URLFieldOverflow = ""
		c.StructuredOversize = config.OversizeLegacy
		c.UploadOversize = config.OversizeLegacy
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
