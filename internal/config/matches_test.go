package config

import "time"

// Matches is the scope test plus "before its expiry date", for the tests of
// this package. Production code asks Config.InForce and MatchesScope, so the
// setting for expired exceptions always decides.
func (e Exception) Matches(host, routeID, method, path string, now time.Time) bool {
	return !e.Expired(now) && e.MatchesScope(host, routeID, method, path)
}
