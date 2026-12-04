package service

import (
	"strings"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/profiles"
)

// Only an explicit profile on this exact host can supply app-specific wording.
// A client-chosen argument or a suggested (not applied) profile cannot.
func findingAppContext(c config.Config, host, path string) string {
	for _, applied := range c.Hosts[host].Profiles {
		p, ok := profiles.Get(applied.ID)
		if !ok || p.Version != applied.Version {
			continue
		}
		for _, scope := range p.Detect.Paths {
			if scope != "" && scope != "/" && (path == scope || strings.HasPrefix(path, strings.TrimSuffix(scope, "/")+"/")) {
				return p.ID
			}
		}
	}
	return ""
}
