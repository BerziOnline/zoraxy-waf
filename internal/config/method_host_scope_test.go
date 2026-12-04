package config

import "testing"

func TestExtraMethodsAreBoundToCanonicalHostNotRouteAlias(t *testing.T) {
	c := Default()
	c.Mode = ModeBlock
	c.Hosts["app.example"] = HostOverride{Mode: ModeReport, Methods: []string{"PATCH", "DELETE"}, Profiles: []AppliedProfile{{ID: "mattermost", Version: 3}}}
	if !c.Effective("APP.EXAMPLE:443", "app.example").AllowsMethod("PATCH") {
		t.Fatal("explicit host lost its method grant")
	}
	if c.Effective("alias.example", "app.example").AllowsMethod("PATCH") {
		t.Fatal("method grant leaked from profile host to another hostname on the same route")
	}
	if c.Effective("alias.example", "app.example").Mode != ModeReport {
		t.Fatal("non-grant route settings must retain their documented inheritance")
	}
	c.Hosts["alias.example"] = HostOverride{Mode: ModeInherit, Methods: []string{"PATCH"}}
	if !c.Effective("alias.example", "app.example").AllowsMethod("PATCH") {
		t.Fatal("explicit alias grant should work")
	}
}
