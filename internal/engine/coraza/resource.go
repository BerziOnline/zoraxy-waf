package coraza

import (
	"strings"

	"github.com/corazawaf/coraza/v3/types"
	"zoraxy-waf-plugin/internal/engine"
)

// These are pinned Coraza parser errors, never raw error text in events.
// A field-count exception must not hide an independent parser resource limit.
func resourceLimit(tx types.Transaction) string {
	msg := tx.(variableState).Variables().RequestBodyErrorMsg().Get()
	switch {
	case strings.Contains(msg, "byte budget"):
		return "json_memory"
	case strings.Contains(msg, "max recursion"):
		return "json_depth"
	}
	return ""
}

func (e *Engine) finish(tx types.Transaction, it *types.Interruption) (engine.Decision, error) {
	d := e.decide(tx, it)
	d.InspectionLimit = resourceLimit(tx)
	if d.InspectionLimit != "" {
		// The parser-error/limit rule is not an attack. Hand resource exhaustion
		// to the explicit host failure policy. A real attack still wins.
		if it == nil || it.RuleID == 200002 || it.RuleID == 200005 {
			d.Interrupted = false
			return d, engine.ErrResourceLimit
		}
	}
	return d, nil
}
