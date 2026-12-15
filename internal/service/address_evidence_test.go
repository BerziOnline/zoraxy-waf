package service

import (
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
)

func TestAddressEvidenceRequiresEverySourceToBeLocal(t *testing.T) {
	now := time.Now().UTC()
	strict := config.Default()
	strict.Mode = config.ModeBlock
	before := strict.Clone()
	before.UploadOversize = "prefix"
	before.Hosts["uploads.example"] = config.HostOverride{Mode: "inherit", UploadOversize: "prefix"}
	a := events.Event{Host: "uploads.example", Method: "POST", Path: "/photo", InspectionLimit: "body", Time: now, ContentClass: "upload", ObservedBodyBytes: 90000, ClientIPChecked: true, ClientIP: "192.168.1.4"}
	legacy := impactFromNewest(before, strict, []events.Event{a}, 0, now)
	if legacy["addresses"].([]ImpactAddress)[0].Trusted {
		t.Fatal("unconfirmed local address preselected")
	}
	a.ClientIPVerified = true
	b := a
	b.Time = now.AddDate(0, 0, -1)
	b.ClientIPClaimed = "192.0.2.1"
	out := impactFromNewest(before, strict, []events.Event{a, b}, 5, now)
	rows := out["addresses"].([]ImpactAddress)
	if len(rows) != 1 || rows[0].Trusted || rows[0].Days != 2 || out["since"] != b.Time || out["until"] != now || len(out["looser_hosts"].([]string)) != 1 {
		t.Fatal(out)
	}
	out = impactFromNewest(before, strict, []events.Event{a}, 0, now)
	if !out["addresses"].([]ImpactAddress)[0].Trusted {
		t.Fatal(out)
	}
}
