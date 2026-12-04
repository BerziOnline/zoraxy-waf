package config

import "testing"

func TestUploadPartialRequiresAnExplicitPath(t *testing.T) {
	c := Default()
	c.UploadOversize = OversizePrefix
	if c.Validate() == nil {
		t.Fatal("global upload prefix would permit every upload path")
	}
	c = Default()
	c.Hosts["app.example"] = HostOverride{Mode: ModeInherit, UploadOversize: OversizePrefix}
	if c.Validate() == nil {
		t.Fatal("host upload prefix would permit every upload path")
	}
}
