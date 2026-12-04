package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/testutil/smtpfixture"
)

func TestReportLoadFailsClosed(t *testing.T) {
	for _, mode := range []string{"malformed", "null", "null-version", "null-map", "future", "truncated", "partially-decoded", "directory", "permission", "parent-file", "missing-symlink"} {
		t.Run(mode, func(t *testing.T) {
			srv := smtpfixture.New(t, nil)
			n := alerts.New("test", nil)
			n.Apply(retrySettings(srv.Port()))
			path := filepath.Join(t.TempDir(), "synthetic-secret@example.com.json")
			original := []byte(`{"delivery_version":1,"delivered":`)
			switch mode {
			case "malformed":
				original = []byte(`{"synthetic-secret@example.com":garbage}`)
			case "null":
				original = []byte("null")
			case "null-version":
				original = []byte(`{"delivery_version":null}`)
			case "null-map":
				original = []byte(`{"delivery_version":1,"delivered":null}`)
			case "future":
				original = []byte(`{"delivery_version":999}`)
			case "partially-decoded":
				original = []byte(`{"delivery_version":1,"delivered":{"weekly/key":"not-a-time-synthetic-secret"}}`)
			case "directory":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "parent-file":
				if err := os.WriteFile(path, []byte("parent"), 0600); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(path, "state.json")
			case "missing-symlink":
				if err := os.Symlink(filepath.Join(t.TempDir(), "absent.json"), path); err != nil {
					t.Fatal(err)
				}
			}
			file := mode != "directory" && mode != "parent-file" && mode != "missing-symlink"
			if file {
				if err := os.WriteFile(path, original, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "permission" {
				if os.Geteuid() == 0 {
					t.Fatal("permission regression must run as unprivileged dev user")
				}
				if err := os.Chmod(path, 0000); err != nil {
					t.Fatal(err)
				}
				defer os.Chmod(path, 0600)
			}
			var logs bytes.Buffer
			old := log.Writer()
			log.SetOutput(&logs)
			defer log.SetOutput(old)
			st := loadReportState(path)
			out, err := sendScheduledReport(context.Background(), n, &st, path, retryReport())
			if err == nil || out.Sent != 0 {
				t.Errorf("invalid state permitted sends: %+v %v", out, err)
			}
			assertMailCounts(t, srv, "a@example.com", 0, 0)
			assertMailCounts(t, srv, "b@example.com", 0, 0)
			if err != nil && strings.Contains(err.Error(), "synthetic-secret") {
				t.Error("diagnostic leaked raw state/path")
			}
			if strings.Contains(logs.String(), "synthetic-secret") {
				t.Error("log leaked raw state/path")
			}
			if mode == "permission" {
				if err := os.Chmod(path, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if file {
				after, e := os.ReadFile(path)
				if e != nil || !bytes.Equal(after, original) {
					t.Fatal("invalid journal overwritten")
				}
			}
		})
	}
}

func TestReportLoadMissingAndValidMigration(t *testing.T) {
	for _, mode := range []string{"missing", "empty-object", "legacy-sink", "legacy-global", "current"} {
		t.Run(mode, func(t *testing.T) {
			srv := smtpfixture.New(t, nil)
			n := alerts.New("test", nil)
			n.Apply(retrySettings(srv.Port()))
			path := filepath.Join(t.TempDir(), "state.json")
			rep := retryReport()
			var b []byte
			switch mode {
			case "empty-object":
				b = []byte("{}")
			case "legacy-sink":
				b, _ = json.Marshal(reportState{Sent: map[string]time.Time{"weekly/mail": rep.From}})
			case "legacy-global":
				b, _ = json.Marshal(reportState{Weekly: rep.From})
			case "current":
				targets, _ := n.ReportTargets()
				delivered := map[string]time.Time{}
				for _, d := range targets {
					delivered["weekly/"+d.Key] = rep.From
				}
				b, _ = json.Marshal(reportState{Version: 1, Delivered: delivered})
			}
			if b != nil {
				if err := os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			st := loadReportState(path)
			out, err := sendScheduledReport(context.Background(), n, &st, path, rep)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if mode == "missing" || mode == "empty-object" {
				want = 2
			}
			if out.Sent != want {
				t.Fatal("migration receipts changed", out)
			}
			if loaded := loadReportState(path); loaded.Version != 1 {
				t.Fatal("new journal unreadable")
			}
		})
	}
}
