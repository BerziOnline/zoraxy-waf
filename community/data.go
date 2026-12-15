// Package communitycontract holds the shared privacy denylist.
package communitycontract

import _ "embed"

// Policy is consumed by the Go client and Worker; golden vectors pin parity.
//
//go:embed privacy.json
var Policy string
