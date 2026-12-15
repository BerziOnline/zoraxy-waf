package service

import (
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
)

// Uploads to one endpoint that carries IDs in its path (Focalboard: team and
// board) are one address. Keeping one board allowed would reject the same
// upload on every other board.
func TestUploadAddressesGroupIDSegments(t *testing.T) {
	now := time.Now().UTC()
	strict := config.Default()
	strict.Mode = config.ModeBlock
	before := strict.Clone()
	before.UploadOversize = "prefix"
	upload := func(path string, day int, local bool) events.Event {
		ev := events.Event{Host: "mm.example", Method: "POST", Path: path, InspectionLimit: "body", Time: now.AddDate(0, 0, -day), ContentClass: "upload", ObservedBodyBytes: 900000, ClientIPChecked: true, ClientIP: "203.0.113.7"}
		if local {
			ev.ClientIP, ev.ClientIPVerified = "192.168.1.4", true
		}
		return ev
	}
	board := func(team, b string) string { return "/plugins/focalboard/api/v2/teams/" + team + "/" + b + "/files" }
	out := impactFromNewest(before, strict, []events.Event{
		upload(board("exampleteam000000000000001", "bexampleboard00000000000001"), 0, true),
		upload(board("exampleteam000000000000001", "bexampleboard00000000000002"), 1, false),
		upload("/api/v4/files", 0, true),
	}, 0, now)
	rows := out["addresses"].([]ImpactAddress)
	if len(rows) != 2 {
		t.Fatalf("want one pattern row and one exact row, got %+v", rows)
	}
	var pattern, exact *ImpactAddress
	for i := range rows {
		switch rows[i].Path {
		case "/plugins/focalboard/api/v2/teams/{id}/{id}/files":
			pattern = &rows[i]
		case "/api/v4/files":
			exact = &rows[i]
		}
	}
	if pattern == nil || exact == nil {
		t.Fatalf("paths: %+v", rows)
	}
	if pattern.Count != 2 || pattern.Days != 2 || pattern.UploadDays != 2 || !pattern.Upload || pattern.Trusted {
		t.Fatalf("merged evidence wrong: %+v", *pattern)
	}
	if exact.Count != 1 || !exact.Trusted {
		t.Fatalf("exact row changed: %+v", *exact)
	}
	// App data stays exact: a pattern there would let more unchecked data through.
	structured := upload(board("exampleteam000000000000001", "bexampleboard00000000000001"), 0, false)
	structured.ContentClass = "structured"
	before.StructuredOversize = "prefix"
	out = impactFromNewest(before, strict, []events.Event{structured}, 0, now)
	if rows := out["addresses"].([]ImpactAddress); len(rows) != 1 || rows[0].Path != structured.Path {
		t.Fatalf("structured rows must keep the exact path: %+v", rows)
	}
}
