package main

import (
	"strings"
	"testing"
)

// The plugin ID sits in its maintainer's namespace: an org.zoraxy.* ID reads
// as an official Zoraxy plugin. Zoraxy keeps on/off and tag bindings per ID,
// so the ID must not change once the plugin is listed. The store names the
// download files after the last part ("waf_linux_amd64").
func TestPluginIDUsesTheMaintainersNamespace(t *testing.T) {
	if pluginID != "io.github.berzionline.zoraxy.waf" {
		t.Fatalf("plugin ID %q", pluginID)
	}
	if parts := strings.Split(pluginID, "."); parts[len(parts)-1] != "waf" {
		t.Fatalf("download names change: %q", pluginID)
	}
}
