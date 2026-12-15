package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// LegacySpeedGCTarget is the GC target the removed boolean "speed_mode" stood for.
const LegacySpeedGCTarget = 200

// migrateLegacy rewrites config files written by earlier plugin versions so the
// strict decoder (DisallowUnknownFields) accepts them. Without it an old file
// would fail to load and the plugin would start on defaults, dropping the
// stored policy.
//
//	speed_mode: true  -> gc_target 200, unless gc_target is set explicitly
//	speed_mode: false -> removed (gc_target keeps its default)
//
// Files without legacy fields are returned unchanged, byte for byte.
func migrateLegacy(data []byte) ([]byte, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		// Not an object: let the strict decoder report the real error.
		return data, nil
	}
	changed, err := migrateAddressActions(raw)
	if err != nil {
		return nil, err
	}
	speed, ok := raw["speed_mode"]
	if !ok {
		if changed {
			return json.Marshal(raw)
		}
		return data, nil
	}
	var on bool
	if err := json.Unmarshal(speed, &on); err != nil {
		return nil, fmt.Errorf("legacy field speed_mode: %w", err)
	}
	delete(raw, "speed_mode")
	if _, explicit := raw["gc_target"]; on && !explicit {
		raw["gc_target"] = json.RawMessage(fmt.Sprint(LegacySpeedGCTarget))
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(raw); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Rewrite only legacy entries. Keep unknown fields for the outer decoder:
// active config must refuse them, whereas history may come from a newer build.
func migrateAddressActions(raw map[string]json.RawMessage) (bool, error) {
	var rows []json.RawMessage
	if len(raw["path_budgets"]) == 0 || json.Unmarshal(raw["path_budgets"], &rows) != nil {
		return false, nil
	}
	changed := false
	for i, row := range rows {
		var fields map[string]json.RawMessage
		if json.Unmarshal(row, &fields) != nil {
			continue
		}
		old, ok := fields["oversize_action"]
		if !ok {
			continue
		}
		for key := range fields {
			if strings.EqualFold(key, "upload_oversize") || strings.EqualFold(key, "structured_oversize") {
				return false, fmt.Errorf("choose either oversize_action or the separate size settings")
			}
		}
		fields["upload_oversize"], fields["structured_oversize"] = old, old
		delete(fields, "oversize_action")
		b, err := json.Marshal(fields)
		if err != nil {
			return false, err
		}
		rows[i] = b
		changed = true
	}
	if changed {
		b, err := json.Marshal(rows)
		if err != nil {
			return false, err
		}
		raw["path_budgets"] = b
	}
	return changed, nil
}
