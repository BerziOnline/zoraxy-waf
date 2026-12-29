package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func falseBlockNotifier(t *testing.T, clock *time.Time, edit func(*Settings)) (*Notifier, *receiver) {
	t.Helper()
	rc := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(rc.handler))
	t.Cleanup(srv.Close)
	n := New("waf", func() time.Time { return *clock })
	s := Defaults()
	s.Enabled, s.CooldownMin = true, 30
	s.Sinks = []Sink{{ID: "a", Name: "json", Format: "json", URL: srv.URL}}
	if edit != nil {
		edit(&s)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	n.Apply(s)
	return n, rc
}

func chatBlock(last time.Time) FalseBlock {
	return FalseBlock{Key: "k1", Host: "chat.example", Method: "POST", Path: "/api/v4/posts", Rule: 932370, Category: "Remote command execution", Where: "Field “message”", Count: 4, Local: true, Last: last}
}

func TestFalseBlockAlertsAreOnByDefault(t *testing.T) {
	if !Defaults().FalseBlocks {
		t.Fatal("possible false blocks must be reported on a fresh install")
	}
}

func TestFalseBlockAlertOncePerPatternThenAfterCooldown(t *testing.T) {
	clock := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	start := clock
	n, rc := falseBlockNotifier(t, &clock, nil)
	tick := func(list ...FalseBlock) { n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: list}) }

	// Blocks from before the plugin started (or before the alert was on)
	// are on the Overview already; a restart must not announce them again.
	tick(chatBlock(start.Add(-time.Hour)))
	if rc.count() != 0 {
		t.Fatalf("a block from before the start must not alert: %v", rc.bodies)
	}
	clock = start.Add(2 * time.Minute)
	tick(chatBlock(start.Add(time.Minute)))
	if rc.count() != 1 {
		t.Fatalf("a new possible false block must alert once, got %d", rc.count())
	}
	var a Alert
	if err := json.Unmarshal([]byte(rc.bodies[0]), &a); err != nil {
		t.Fatal(err)
	}
	if a.Key != "false-block:k1" || a.Severity != "warning" || a.Title != "Possible false block" {
		t.Fatalf("alert head wrong: %+v", a)
	}
	for _, want := range []string{"chat.example", "POST /api/v4/posts", "4 times", "rule 932370", "Remote command execution", "field “message”", "your own network", "stay blocked", "Overview"} {
		if !strings.Contains(a.Message, want) {
			t.Errorf("message lacks %q: %s", want, a.Message)
		}
	}
	if a.Fields["host"] != "chat.example" || a.Fields["rule"] != "932370" || a.Fields["origin"] != "own network" || a.Fields["count"] != "4" {
		t.Fatalf("fields wrong: %v", a.Fields)
	}
	// Nothing new: silent.
	clock = start.Add(3 * time.Minute)
	tick(chatBlock(start.Add(time.Minute)))
	if rc.count() != 1 {
		t.Fatalf("the same blocks must not alert again, got %d", rc.count())
	}
	// Blocked again, but inside the repeat time: silent for now ...
	clock = start.Add(10 * time.Minute)
	tick(chatBlock(start.Add(9 * time.Minute)))
	if rc.count() != 1 {
		t.Fatalf("a repeat inside the cooldown must wait, got %d", rc.count())
	}
	// ... and reported once the repeat time has passed.
	clock = start.Add(33 * time.Minute)
	tick(chatBlock(start.Add(9 * time.Minute)))
	if rc.count() != 2 {
		t.Fatalf("a block that went on must alert after the cooldown, got %d", rc.count())
	}
}

func TestFalseBlockAlertNamesRecurringOrigin(t *testing.T) {
	clock := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	n, rc := falseBlockNotifier(t, &clock, nil)
	b := chatBlock(clock.Add(time.Minute))
	b.Local, b.Count = false, 7
	clock = clock.Add(2 * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: []FalseBlock{b}})
	if rc.count() != 1 {
		t.Fatalf("want one alert, got %d", rc.count())
	}
	var a Alert
	_ = json.Unmarshal([]byte(rc.bodies[0]), &a)
	if !strings.Contains(a.Message, "several addresses over at least a day") || a.Fields["origin"] != "several clients" || strings.Contains(a.Message, "your own network") {
		t.Fatalf("recurring origin wrong: %s %v", a.Message, a.Fields)
	}
}

func TestFalseBlockAlertsOffSendNothing(t *testing.T) {
	clock := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	n, rc := falseBlockNotifier(t, &clock, func(s *Settings) { s.FalseBlocks = false })
	clock = clock.Add(2 * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: []FalseBlock{chatBlock(clock.Add(-time.Minute))}})
	if rc.count() != 0 {
		t.Fatalf("switched off, got %v", rc.bodies)
	}
}

func TestFalseBlockAlertTurnedOnLaterSkipsOlderBlocks(t *testing.T) {
	clock := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	n, rc := falseBlockNotifier(t, &clock, func(s *Settings) { s.FalseBlocks = false })
	clock = clock.Add(time.Hour)
	s := n.settings.Clone()
	s.FalseBlocks = true
	n.Apply(s)
	clock = clock.Add(time.Minute)
	// Blocked while the alert was off: already on the Overview.
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: []FalseBlock{chatBlock(clock.Add(-30 * time.Minute))}})
	if rc.count() != 0 {
		t.Fatalf("blocks from before turning it on must not alert: %v", rc.bodies)
	}
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: []FalseBlock{chatBlock(clock)}})
	if rc.count() != 1 {
		t.Fatalf("a block after turning it on must alert, got %d", rc.count())
	}
}

func TestManyFalseBlocksAtOnceComeAsOneMessage(t *testing.T) {
	clock := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	n, rc := falseBlockNotifier(t, &clock, nil)
	var list []FalseBlock
	for i := range 5 {
		b := chatBlock(clock.Add(time.Minute))
		b.Key, b.Path, b.Count = fmt.Sprint("p", i), fmt.Sprint("/api/v4/thing", i), 10-i
		list = append(list, b)
	}
	clock = clock.Add(2 * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: list})
	if rc.count() != 1 {
		t.Fatalf("five patterns at once must come as one message, got %d", rc.count())
	}
	var a Alert
	_ = json.Unmarshal([]byte(rc.bodies[0]), &a)
	if a.Title != "Possible false blocks" || !strings.Contains(a.Message, "5 kinds of request") || !strings.Contains(a.Message, "/api/v4/thing0") || !strings.Contains(a.Message, "and 2 more") || a.Severity != "warning" {
		t.Fatalf("bundle wrong: %+v", a)
	}
	// All five count as reported.
	clock = clock.Add(time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: list})
	if rc.count() != 1 {
		t.Fatalf("reported patterns must stay quiet, got %d", rc.count())
	}
}

func TestFalseBlockOfferedAgainWhenTheQueueRefusedIt(t *testing.T) {
	clock := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	n, rc := falseBlockNotifier(t, &clock, nil)
	b := chatBlock(clock.Add(time.Minute))
	clock = clock.Add(2 * time.Minute)
	n.mu.Lock()
	n.queueBlocked = true // unreadable journal: nothing is queued
	n.mu.Unlock()
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: []FalseBlock{b}})
	if rc.count() != 0 {
		t.Fatalf("a refused queue delivers nothing, got %d", rc.count())
	}
	n.mu.Lock()
	n.queueBlocked = false
	n.mu.Unlock()
	clock = clock.Add(time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: []FalseBlock{b}})
	if rc.count() != 1 {
		t.Fatalf("a refused message must be offered again, got %d", rc.count())
	}
}

func TestBundledPatternsKeepTheirCooldown(t *testing.T) {
	clock := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	start := clock
	n, rc := falseBlockNotifier(t, &clock, nil)
	var list []FalseBlock
	for i := range 4 {
		b := chatBlock(start.Add(time.Minute))
		b.Key, b.Path = fmt.Sprint("p", i), fmt.Sprint("/api/v4/thing", i)
		list = append(list, b)
	}
	clock = start.Add(2 * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: list})
	if rc.count() != 1 {
		t.Fatalf("four new patterns come as one message, got %d", rc.count())
	}
	// One of them is blocked again soon after: it waits for the cooldown.
	list[0].Last = start.Add(4 * time.Minute)
	clock = start.Add(5 * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: list})
	if rc.count() != 1 {
		t.Fatalf("a bundled pattern must keep the cooldown, got %d", rc.count())
	}
	clock = start.Add(33 * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: list})
	if rc.count() != 2 || !strings.Contains(rc.bodies[1], "/api/v4/thing0") || !strings.Contains(rc.bodies[1], `"key":"false-block:p0"`) {
		t.Fatalf("after the cooldown the pattern alerts on its own: %d %v", rc.count(), rc.bodies[1:])
	}
}

func TestThreeNewPatternsComeOneByOne(t *testing.T) {
	clock := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	n, rc := falseBlockNotifier(t, &clock, nil)
	var list []FalseBlock
	for i := range 3 {
		b := chatBlock(clock.Add(time.Minute))
		b.Key = fmt.Sprint("p", i)
		list = append(list, b)
	}
	clock = clock.Add(2 * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: list})
	if rc.count() != 3 {
		t.Fatalf("three patterns come as three messages, got %d", rc.count())
	}
}

func TestApplyWithFalseBlocksStillOnKeepsWhatWasReported(t *testing.T) {
	clock := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	n, rc := falseBlockNotifier(t, &clock, nil)
	b := chatBlock(clock.Add(time.Minute))
	clock = clock.Add(2 * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: []FalseBlock{b}})
	s := n.settings.Clone()
	s.CooldownMin = 45 // another setting saved; the switch stays on
	n.Apply(s)
	clock = clock.Add(time.Hour)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: []FalseBlock{b}})
	if rc.count() != 1 {
		t.Fatalf("saving other settings must not announce reported blocks again, got %d", rc.count())
	}
}

func TestFalseBlockMixedOriginSaysSome(t *testing.T) {
	clock := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	n, rc := falseBlockNotifier(t, &clock, nil)
	b := chatBlock(clock.Add(time.Minute))
	b.Local, b.LocalCount, b.Count = false, 2, 6
	clock = clock.Add(2 * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: []FalseBlock{b}})
	var a Alert
	_ = json.Unmarshal([]byte(rc.bodies[0]), &a)
	if !strings.Contains(a.Message, "2 of them came from your own network") || a.Fields["origin"] != "own network and others" {
		t.Fatalf("mixed origin wrong: %s %v", a.Message, a.Fields)
	}
}

func TestReportedPatternMissingOnceIsNotAnnouncedAgain(t *testing.T) {
	clock := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	n, rc := falseBlockNotifier(t, &clock, nil)
	b := chatBlock(clock.Add(time.Minute))
	clock = clock.Add(2 * time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: []FalseBlock{b}})
	clock = clock.Add(time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: true}) // briefly not flagged
	clock = clock.Add(time.Hour)
	n.Tick(context.Background(), Probe{EngineOK: true, FalseBlocks: []FalseBlock{b}})
	if rc.count() != 1 {
		t.Fatalf("the same blocks must not be announced again after a gap, got %d", rc.count())
	}
}

// The alert names the addresses the blocks came from, like the attack-wave
// alert: the admin who reads it needs to recognise the device or client.
func TestFalseBlockAlertNamesItsSources(t *testing.T) {
	b := chatBlock(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	b.Sources = []Top{{Key: "192.168.1.8", Count: 3}, {Key: "192.168.1.9", Count: 1}}
	b.DistinctSources = 2
	a := falseBlockAlert(b)
	if !strings.Contains(a.Message, "Sources: `192.168.1.8` 3 · `192.168.1.9` 1.") || a.Fields["sources"] != "192.168.1.8 (3), 192.168.1.9 (1)" {
		t.Fatalf("sources missing: %s %v", a.Message, a.Fields)
	}
	b.Sources, b.DistinctSources = b.Sources[:1], 4
	a = falseBlockAlert(b)
	if !strings.Contains(a.Message, "Sources: `192.168.1.8` 3 · 3 more IPs.") {
		t.Fatalf("more sources not counted: %s", a.Message)
	}
	b.Sources, b.DistinctSources = nil, 0
	if a = falseBlockAlert(b); strings.Contains(a.Message, "Sources:") {
		t.Fatalf("no sources, no line: %s", a.Message)
	}
}

// Several attack types in one field are no typical mistake: the notice must
// not talk the admin into allowing it, and names the device to look at.
func TestMixedAttackIsNotCalledAMistake(t *testing.T) {
	b := chatBlock(time.Now())
	b.Mixed = []string{"Cross-site scripting (XSS)", "SQL injection"}
	b.Sources, b.DistinctSources = []Top{{Key: "192.168.1.8", Count: 4}}, 1
	a := falseBlockAlert(b)
	if a.Title != "Blocked attack pattern from your own network" || strings.Contains(a.Message, "most likely a user") || strings.Contains(a.Message, "allow them") {
		t.Errorf("%s: %s", a.Title, a.Message)
	}
	for _, want := range []string{"Cross-site scripting (XSS) and SQL injection in the same field", "Keep blocking", "192.168.1.8", "check the device"} {
		if !strings.Contains(a.Message, want) {
			t.Errorf("missing %q: %s", want, a.Message)
		}
	}
	b.Local, b.LocalCount = false, 0
	if a := falseBlockAlert(b); a.Title != "Blocked attack pattern from several addresses" || strings.Contains(a.Message, "check the device") {
		t.Errorf("%s: %s", a.Title, a.Message)
	}
}

func TestSecurityTestNotice(t *testing.T) {
	b := FalseBlock{Key: "probe:a1", Host: "api.example", Count: 31, Local: true, Last: time.Now(), Sources: []Top{{Key: "192.168.1.8", Count: 31}}, DistinctSources: 1, Scan: &Scan{Kinds: 9, Seconds: 14}}
	a := falseBlockAlert(b)
	if a.Title != "Security test or scan from your own network" || strings.Contains(a.Message, "allow them") {
		t.Errorf("%s: %s", a.Title, a.Message)
	}
	for _, want := range []string{"api.example: 31 requests", "9 different kinds of check within 14 seconds", "192.168.1.8", "check the device"} {
		if !strings.Contains(a.Message, want) {
			t.Errorf("missing %q: %s", want, a.Message)
		}
	}
	b.Scan, b.Strong = nil, "3 SQL injection checks"
	if a := falseBlockAlert(b); a.Title != "Blocked attack pattern from your own network" || !strings.Contains(a.Message, "3 SQL injection checks hit the same field") {
		t.Errorf("%s: %s", a.Title, a.Message)
	}
}
