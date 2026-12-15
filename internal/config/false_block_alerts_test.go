package config

import "testing"

// A file written before the false-block alert existed gets it switched on,
// like a fresh install; an explicit choice is kept.
func TestFalseBlockAlertsOnForOlderFilesExplicitOffKept(t *testing.T) {
	old, err := parse([]byte(`{"schema_version":1,"engine":"coraza","mode":"block","alerts":{"enabled":true,"burst_count":50,"burst_window_min":5,"cooldown_min":30}}`), true)
	if err != nil {
		t.Fatal(err)
	}
	if !old.Alerts.FalseBlocks {
		t.Error("a file without false_blocks must report possible false blocks")
	}
	off, err := parse([]byte(`{"schema_version":1,"engine":"coraza","mode":"block","alerts":{"enabled":true,"burst_count":50,"burst_window_min":5,"cooldown_min":30,"false_blocks":false}}`), true)
	if err != nil {
		t.Fatal(err)
	}
	if off.Alerts.FalseBlocks {
		t.Error("an explicit false_blocks=false must stay off")
	}
	if !Default().Alerts.FalseBlocks {
		t.Error("fresh install must report possible false blocks")
	}
}
