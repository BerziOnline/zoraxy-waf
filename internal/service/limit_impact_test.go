package service

import (
	"fmt"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
)

func TestPreviewSeparatesLearningHostsAndHonoursMoreSpecificLimits(t *testing.T) {
	s, _ := learningService(t, 7)
	before := s.Current()
	before.MaxFields = 2000
	before.FieldOverflow = "block_notify"
	before.Hosts["off.example"] = config.HostOverride{Mode: "off"}
	before.Hosts["route.example"] = config.HostOverride{MaxFields: 2000, Mode: "inherit"}
	before.PathBudgets = []config.PathBudget{{ID: "bulk", CreatedAt: s.Now(), Host: "learning.example", Path: "/saved", Method: "POST", BodyMaxFields: 2000, URLMaxFields: 2000}}
	before.Exceptions = []config.Exception{{Host: "learning.example", Path: "/except", Method: "POST", RuleID: config.FieldLimitRuleBody, CreatedAt: s.Now(), NoExpiry: true}}
	after := before.Clone()
	after.MaxFields = 1000
	for _, h := range []struct{ host, route, path string }{{"alias.example", "route.example", "/bulk"}, {"off.example", "", "/bulk"}, {"learning.example", "", "/saved"}, {"learning.example", "", "/except"}, {"learning.example", "", "/bulk"}} {
		s.ev.Add(events.Event{ID: events.NewID(), Time: s.Now(), Host: h.host, RouteID: h.route, Path: h.path, Method: "POST", InspectionLimit: "fields", BodyFields: 1500})
	}
	rows := s.GlobalLimitImpact(before, after)["addresses"].([]ImpactAddress)
	if len(rows) != 1 || rows[0].Host != "learning.example" || rows[0].Path != "/bulk" || !rows[0].Learning {
		t.Fatalf("unexpected rows: %+v", rows)
	}
}
func TestPreviewKeepsStrictUploadsAndSmallFieldCountsInformational(t *testing.T) {
	before := config.Default()
	before.Mode = config.ModeBlock
	before.FieldOverflow = "prefix_notify"
	after := before.Clone()
	after.FieldOverflow = "block_notify"
	rows := []events.Event{{Host: "app.example", Method: "POST", Path: "/photos", InspectionLimit: "body", ContentClass: "upload", Status: 413, ObservedBodyBytes: 90000}, {Host: "app.example", Method: "POST", Path: "/entries", InspectionLimit: "fields", BodyFields: 120}}
	data := impactFromNewest(before, after, rows, 0, time.Now())
	if len(data["addresses"].([]ImpactAddress)) != 0 || data["unchanged"] == nil {
		t.Fatalf("unchanged addresses must be separate from decisions: %v", data)
	}
	info := data["unchanged"].([]unchangedLimit)
	if len(info) != 2 || info[0].Fields != 120 || info[1].Kind != "upload" {
		t.Fatal(info)
	}
}

func TestMixedRouteHistoryNeverOffersKeepingAnAlreadyStrictUpload(t *testing.T) {
	before := config.Default()
	before.Mode = config.ModeBlock
	before.Hosts["loose.example"] = config.HostOverride{Mode: "inherit", UploadOversize: "prefix"}
	after := before.Clone()
	delete(after.Hosts, "loose.example")
	e := events.Event{Host: "files.example", Method: "POST", Path: "/files", InspectionLimit: "body", ContentClass: "upload", ObservedBodyBytes: 90000}
	loose := e
	loose.RouteID = "loose.example"
	for _, history := range [][]events.Event{{e, loose}, {loose, e}} {
		data := impactFromNewest(before, after, history, 0, time.Now())
		rows := data["addresses"].([]ImpactAddress)
		if len(rows) != 1 || !rows[0].Upload || !rows[0].StrictUpload || rows[0].Count != 1 || len(data["unchanged"].([]unchangedLimit)) != 0 {
			t.Fatalf("strict and newly affected observations must share one non-selectable row: %+v", data)
		}
	}
}

func TestPreviewCountsAllEventsBehindClippedInformationRows(t *testing.T) {
	before := config.Default()
	before.Mode = config.ModeBlock
	before.FieldOverflow = "prefix_notify"
	after := before.Clone()
	after.FieldOverflow = "block_notify"
	e := events.Event{Host: "app.example", Method: "POST", InspectionLimit: "fields", BodyFields: 2000}
	var history []events.Event
	for i := 0; i < 199; i++ {
		e.Path = fmt.Sprintf("/batch/%d", i)
		history = append(history, e)
	}
	e.BodyFields = 1
	for _, path := range []string{"/a", "/b", "/b", "/c"} {
		e.Path = path
		history = append(history, e)
	}
	v := impactFromNewest(before, after, history, 7, time.Now())
	info := v["unchanged"].([]unchangedLimit)
	if len(v["addresses"].([]ImpactAddress)) != 199 || len(info) != 1 || info[0].Path != "/a" || v["undisplayed_events"] != 3 || v["omitted_events"] != 7 {
		t.Fatalf("choices take priority; count every hidden event, not just distinct rows: info=%v hidden=%v", info, v["undisplayed_events"])
	}
}

func TestPreviewBoundsEvaluatedRequestsAndDisplayedAddresses(t *testing.T) {
	before := config.Default()
	before.Mode = config.ModeLearn
	before.FieldOverflow = "prefix_notify"
	after := before.Clone()
	after.FieldOverflow = "block_notify"
	var rows []events.Event
	for i := 0; i < 5000; i++ {
		rows = append(rows, events.Event{Host: "app.example", Method: "POST", Path: fmt.Sprintf("/batch/%d", i%201), InspectionLimit: "fields", BodyFields: 2000})
	}
	v := impactFromNewest(before, after, rows, 7, time.Now())
	if len(v["addresses"].([]ImpactAddress)) != 200 || v["checked_events"] != 5000 || v["omitted_events"] != 7 || v["undisplayed_events"].(int) == 0 {
		t.Fatal(v["checked_events"], v["omitted_events"], v["undisplayed_events"])
	}
}
