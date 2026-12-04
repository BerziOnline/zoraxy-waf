package config

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestLimitAlertMigrationOnlyVisibility(t *testing.T) {
	for _, mode := range []string{ModeBlock, ModeLearn, ModeReport, ModeOff} {
		for _, field := range []string{FieldOverflowBlock, FieldOverflowPrefix} {
			before := Default()
			before.Mode = mode
			before.FieldOverflow = field
			before.Hosts["app.example"] = HostOverride{Mode: ModeInherit, MaxFields: 800, FieldOverflow: field}
			raw, _ := json.Marshal(before)
			var old map[string]any
			json.Unmarshal(raw, &old)
			a := old["alerts"].(map[string]any)
			for _, k := range []string{"limit_block_delivery", "limit_alert_window_minutes", "limit_partial_alerts", "learning_limit_alerts"} {
				delete(a, k)
			}
			raw, _ = json.Marshal(old)
			after, err := parse(raw, true)
			if err != nil {
				t.Fatal(err)
			}
			if after.Alerts.LimitBlockDelivery != "first_then_summary" || after.Alerts.LimitAlertWindowMinutes != 15 || !after.Alerts.LimitPartialAlerts || !after.Alerts.LearningLimitAlerts {
				t.Fatalf("defaults %+v", after.Alerts)
			}
			for _, host := range []string{"app.example", "other.example"} {
				if !reflect.DeepEqual(before.Effective(host, ""), after.Effective(host, "")) {
					t.Fatalf("traffic policy changed: %s %s", mode, host)
				}
			}
			after.Alerts = before.Alerts
			// Parse normalizes empty slices; compare the serialized config, not nil slices.
			b, _ := json.Marshal(before)
			c, _ := json.Marshal(after)
			var bm, cm map[string]any
			json.Unmarshal(b, &bm)
			json.Unmarshal(c, &cm)
			if !reflect.DeepEqual(bm, cm) {
				t.Fatal("non-alert configuration changed")
			}
		}
	}
}
