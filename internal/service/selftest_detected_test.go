package service

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

func TestDetected(t *testing.T) {
	if raceBuild {
		t.Skip("real deadline verified without race")
	}
	s := newSvc(t, Options{MaintenanceEvery: -1})
	setMode(t, s, config.ModeLearn)
	r, err := s.SelfTest(context.Background(), "learn.example")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r.Checks[1])
	var row map[string]any
	json.Unmarshal(b, &row)
	if row["detected"] != true {
		t.Fatal(string(b))
	}
}

func TestRealLimitDeliveries(t *testing.T) {
	for _, tc := range []struct {
		name, content, policy string
		want                  int64
	}{{"upload-prefix", "application/octet-stream", "prefix", 0}, {"JSON-prefix", "application/json", "prefix", 0}, {"upload-block", "application/octet-stream", "reject", 1}, {"ambiguous-prefix", "application/json", "prefix", 1}, {"unknown-prefix", "application/x-unknown", "prefix", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			var text, jsonCount, mail atomic.Int64
			hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/text" {
					text.Add(1)
				} else {
					jsonCount.Add(1)
				}
			}))
			defer hook.Close()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					func() {
						defer conn.Close()
						fmt.Fprint(conn, "220 fixture ESMTP\r\n")
						reader := bufio.NewReader(conn)
						data := false
						for {
							line, err := reader.ReadString('\n')
							if err != nil {
								return
							}
							if data {
								if line == ".\r\n" {
									data = false
									mail.Add(1)
									fmt.Fprint(conn, "250 accepted\r\n")
								}
								continue
							}
							switch {
							case strings.HasPrefix(line, "DATA"):
								data = true
								fmt.Fprint(conn, "354 data\r\n")
							case strings.HasPrefix(line, "QUIT"):
								fmt.Fprint(conn, "221 bye\r\n")
								return
							default:
								fmt.Fprint(conn, "250 ok\r\n")
							}
						}
					}()
				}
			}()
			defer func() { ln.Close(); <-done }()
			_, port, _ := net.SplitHostPort(ln.Addr().String())
			pnum, _ := strconv.Atoi(port)
			s := newSvc(t, Options{MaintenanceEvery: -1, Build: func(config.Config) (engine.Engine, error) { return &fakeEngine{}, nil }})
			setMode(t, s, config.ModeBlock, func(c *config.Config) {
				c.MaxBodyKB = 1
				c.UploadOversize = "reject"
				c.StructuredOversize = "reject"
				c.PathBudgets = []config.PathBudget{{ID: "upload", Host: "app.example", Method: "POST", Path: "/upload", StructuredOversize: tc.policy, UploadOversize: tc.policy, CreatedAt: s.Now()}}
				c.Alerts.Enabled = true
				c.Alerts.EngineHealth = false
				c.Alerts.BurstCount = 1
				c.Alerts.LimitPartialAlerts = true
				c.Alerts.Sinks = []alerts.Sink{{ID: "text", Format: "text", URL: hook.URL + "/text"}, {ID: "json", Format: "json", URL: hook.URL + "/json"}, {ID: "mail", Format: "email", To: "ops@example.com"}}
				c.Alerts.SMTP = alerts.SMTP{Host: "127.0.0.1", Port: pnum, Security: "none", From: "waf@example.com"}
			})
			p := payload("POST", "/upload", strings.Repeat("a", 2048), withHost("app.example", ""))
			p.Header["Content-Type"] = []string{tc.content}
			if tc.name == "ambiguous-prefix" {
				p.Header["content-type"] = []string{"application/octet-stream"}
			}
			callSniff(t, s, p)
			s.AlertTick()
			s.AlertTick()
			for name, n := range map[string]int64{"Mattermost/text": text.Load(), "webhook": jsonCount.Load(), "mail": mail.Load()} {
				if n != tc.want {
					t.Errorf("%s deliveries=%d want %d", name, n, tc.want)
				}
			}
			rows := s.Events().List(events.Filter{})
			if len(rows) != 1 {
				t.Fatalf("events=%d", len(rows))
			}
			if tc.want == 0 && (rows[0].Severity != "log" || s.Alerts().LimitReportStats().Recorded != 0 || s.Alerts().Stats().Sent != 0) {
				t.Fatalf("a chosen partial check must only log: %+v", rows[0])
			}
		})
	}
}
