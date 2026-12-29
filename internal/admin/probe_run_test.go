package admin

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
)

// ruleHit is a request of your own network that one rule refused.
func ruleHit(id, method, path string, at time.Time, rule int, field string) events.Event {
	ev := blockedUpload(id, path, "192.168.1.8", at)
	ev.Method, ev.Status, ev.InspectionLimit, ev.LimitAction, ev.ContentClass = method, 403, "", "", ""
	ev.ClientIPVerified = true
	ev.Matches = []engine.Match{{RuleID: rule, Targets: []string{field}}}
	return ev
}

// securityTest: eight different attacks within three seconds, as a scanner sends them.
func securityTest(prefix string, at time.Time) []events.Event {
	size := blockedUpload(prefix+"8", "/orders", "192.168.1.8", at.Add(2800*time.Millisecond))
	size.ClientIPVerified, size.ContentClass = true, "structured"
	return []events.Event{
		ruleHit(prefix+"1", "GET", "/search", at, 941100, "ARGS:q"),
		ruleHit(prefix+"2", "DELETE", "/orders", at.Add(400*time.Millisecond), 911100, "REQUEST_METHOD"),
		ruleHit(prefix+"3", "POST", "/comments", at.Add(800*time.Millisecond), 933130, "ARGS:text"),
		ruleHit(prefix+"4", "GET", "/download", at.Add(1200*time.Millisecond), 930110, "ARGS:file"),
		ruleHit(prefix+"5", "GET", "/", at.Add(1600*time.Millisecond), 913100, "REQUEST_HEADERS:User-Agent"),
		ruleHit(prefix+"6", "POST", "/login", at.Add(2000*time.Millisecond), 942130, "ARGS:user"),
		ruleHit(prefix+"7", "POST", "/comments", at.Add(2400*time.Millisecond), 944150, "ARGS:text"),
		size,
	}
}

func TestProbeRuns(t *testing.T) {
	at := time.Now().UTC().Add(-time.Hour)
	test := securityTest("a", at)
	slow, others := securityTest("b", at), securityTest("c", at)
	for i := range slow {
		slow[i].Time = at.Add(time.Duration(i) * 25 * time.Second)
		others[i].ClientIP = fmt.Sprintf("192.168.1.%d", 10+i)
	}
	// Someone writes program code into a wiki page: three attack types, two addresses.
	wiki := []events.Event{
		ruleHit("d1", "POST", "/page/preview", at, 933160, "ARGS:body"),
		ruleHit("d2", "POST", "/page/preview", at.Add(4*time.Second), 941160, "ARGS:body"),
		ruleHit("d3", "POST", "/page/preview", at.Add(9*time.Second), 932160, "ARGS:body"),
		ruleHit("d4", "POST", "/page/save", at.Add(15*time.Second), 941160, "ARGS:body"),
	}
	for name, c := range map[string]struct {
		rows []events.Event
		want int
	}{"security test": {test, 8}, "spread over minutes": {slow, 0}, "different devices": {others, 0}, "code in a wiki": {wiki, 0}} {
		if got := probeRuns(c.rows); len(got) != c.want {
			t.Errorf("%s: %d requests, want %d", name, len(got), c.want)
		}
	}
	run := probeRuns(test)["a1"]
	if run == nil || run.Requests != 8 || run.Kinds != 8 || run.Seconds != 3 || run.ID != "a8" {
		t.Fatalf("%+v", run)
	}
	again := probeRuns(append(securityTest("e", at.Add(time.Hour)), test...))
	if len(again) != 16 || again["a1"] == again["e1"] {
		t.Error("two tests an hour apart are two runs")
	}
}

// One task, one decision, one notice; Undo asks about all of it again.
func TestSecurityTestIsOneTask(t *testing.T) {
	s, h := setup(t)
	strictSizes(t, s, nil)
	at := time.Now().UTC().Add(-time.Hour)
	for _, ev := range securityTest("a", at) {
		s.Events().Add(ev)
	}
	activity := func() decisionActivity {
		t.Helper()
		var a decisionActivity
		if w := call(h, "GET", "/ui/api/decision-activity", "", "trusted", ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &a) != nil {
			t.Fatal(w.Code, w.Body)
		}
		return a
	}
	a := activity()
	// The known scanner is no task, like before.
	if len(a.Probes) != 1 || a.Probes[0].Open != 7 || a.Probes[0].OpenID != "a8" || a.Probes[0].Requests != 8 || a.Possible != 0 || len(a.Large) != 0 {
		t.Fatalf("%+v", a)
	}
	for _, path := range []string{"events?limit=20", "events/a1", "event-groups?action=blocked"} {
		if w := call(h, "GET", "/ui/api/"+path, "", "trusted", ""); !strings.Contains(w.Body.String(), `"probe":{"id":"a8"`) {
			t.Errorf("%s: %s", path, w.Body)
		}
	}
	if b := s.FalseBlocks(); len(b) != 1 || b[0].Scan == nil || b[0].Scan.Kinds != 8 || b[0].Count != 8 || b[0].Scan.Event != "a7" && b[0].Scan.Event != "a8" || !b[0].Local {
		t.Errorf("one notice: %+v", b)
	}
	type answer struct {
		Task, Kept bool
		Scan       *struct {
			Open  int
			Until time.Time
		}
	}
	state := func(id string) (x answer) {
		t.Helper()
		if w := call(h, "GET", "/ui/api/events/keep?id="+id, "", "trusted", ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &x) != nil {
			t.Fatal(w.Code, w.Body)
		}
		return x
	}
	decide := func(id string, keep bool, scan *time.Time, want int) {
		t.Helper()
		body := fmt.Sprintf(`{"id":%q,"keep":%t}`, id, keep)
		if scan != nil {
			body = fmt.Sprintf(`{"id":%q,"keep":%t,"scan":true,"until":%q}`, id, keep, scan.Format(time.RFC3339Nano))
		}
		if w := call(h, "POST", "/ui/api/events/keep", body, "trusted", "trusted"); w.Code != want {
			t.Fatal(w.Code, w.Body)
		}
	}
	fresh := func() decisionActivity {
		t.Helper()
		time.Sleep(decisionRefresh + 100*time.Millisecond)
		return activity()
	}

	x := state("a6")
	if !x.Task || x.Kept || x.Scan == nil || x.Scan.Open != 7 || !x.Scan.Until.Equal(at.Add(2800*time.Millisecond)) {
		t.Fatalf("%+v", x)
	}
	// Another device sent one of these requests on its own: its task stays.
	other := ruleHit("b1", "GET", "/search", at.Add(time.Minute), 941100, "ARGS:q")
	other.ClientIP = "192.168.1.9"
	s.Events().Add(other)
	fresh()
	tomorrow := time.Now().Add(24 * time.Hour)
	decide("a6", true, &tomorrow, 409)
	decide("a6", true, nil, 409) // never as a pattern of all devices
	decide("a6", true, &x.Scan.Until, 200)
	if a := activity(); len(a.Probes) != 0 || a.Possible != 1 || len(a.Large) != 0 || len(s.FalseBlocks()) != 1 {
		t.Fatalf("the test is decided, the other device is not: %+v", a)
	}
	if y := state("a2"); y.Task || !y.Kept || y.Scan == nil {
		t.Fatalf("%+v", y)
	}
	decide("a1", true, &x.Scan.Until, 409)
	// A new test of the same device is a new task, and only the new one.
	later := securityTest("c", at.Add(20*time.Minute))
	for _, ev := range later {
		s.Events().Add(ev)
	}
	if a := fresh(); len(a.Probes) != 1 || a.Probes[0].Open != 7 || a.Probes[0].Requests != 8 || a.Probes[0].OpenID != "c8" {
		t.Fatalf("%+v", a)
	}
	z := state("c6")
	decide("c6", true, &z.Scan.Until, 200)
	if a := activity(); len(a.Probes) != 0 {
		t.Fatalf("%+v", a)
	}
	// Undo takes back exactly this click, not the first decision, and no
	// click of another tab.
	decide("c6", false, &x.Scan.Until, 409)
	decide("c6", false, &z.Scan.Until, 200)
	if a := activity(); len(a.Probes) != 1 || a.Probes[0].Open != 7 {
		t.Fatalf("%+v", a)
	}
	if k := openKeptBlocks(s.DataDir()); len(k.m) != 1 {
		t.Fatalf("the first decision survives a restart: %+v", k.m)
	}
	// The same request outside a test: that pattern is a question of its own.
	s.Events().Add(ruleHit("z1", "GET", "/search", at.Add(40*time.Minute), 941100, "ARGS:q"))
	if a := fresh(); a.Possible != 2 || a.Probes[0].Open != 7 {
		t.Fatalf("%+v", a)
	}
	if y := state("z1"); y.Scan != nil || !y.Task {
		t.Fatalf("%+v", y)
	}
	decide("z1", true, nil, 200)
	if a := activity(); a.Possible != 0 || len(a.Probes) != 1 || a.Probes[0].Open != 6 {
		t.Fatalf("a single decision holds for the pattern, as before: %+v", a)
	}
}

// Request-format checks have a safe variant; the preview must not refuse it.
func TestPreviewOfASafeFormatVariant(t *testing.T) {
	s, h := setup(t)
	s.Events().Add(ruleHit("p1", "POST", "/orders/import", time.Now().UTC().Add(-time.Minute), 920420, "REQUEST_HEADERS:Content-Type"))
	part := `{"parts":[{"rule_id":920420,"method":"POST","host":"studio.example","exact_host":true,"path":"/orders/import","path_syntax":2,"argument":"","protocol":"%s"}],"address":null}`
	w := call(h, "POST", "/ui/api/exceptions/preview", fmt.Sprintf(part, "body-form"), "trusted", "trusted")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"would_pass":1`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if w := call(h, "POST", "/ui/api/exceptions/preview", fmt.Sprintf(part, "anything"), "trusted", "trusted"); w.Code != 400 {
		t.Errorf("unknown variant: %d %s", w.Code, w.Body)
	}
}

// The test goes on after the decision: only the new request is asked about.
func TestSecurityTestThatGoesOn(t *testing.T) {
	s, h := setup(t)
	strictSizes(t, s, nil)
	at := time.Now().UTC().Add(-time.Hour)
	for _, ev := range append(securityTest("a", at), securityTest("b", at.Add(-10*time.Minute))...) {
		s.Events().Add(ev)
	}
	var a decisionActivity
	read := func() {
		t.Helper()
		a = decisionActivity{}
		if w := call(h, "GET", "/ui/api/decision-activity", "", "trusted", ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &a) != nil {
			t.Fatal(w.Code, w.Body)
		}
	}
	read()
	if len(a.Probes) != 1 || a.Probes[0].Runs != 2 || a.Probes[0].Open != 14 || a.Probes[0].Requests != 8 {
		t.Fatalf("two tests of a device are one task: %+v", a.Probes)
	}
	body := fmt.Sprintf(`{"id":"a1","keep":true,"scan":true,"until":%q}`, a.Probes[0].Last.Format(time.RFC3339Nano))
	if w := call(h, "POST", "/ui/api/events/keep", body, "trusted", "trusted"); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	s.Events().Add(ruleHit("a9", "POST", "/profile", at.Add(7*time.Second), 932130, "ARGS:name"))
	time.Sleep(decisionRefresh + 100*time.Millisecond)
	read()
	if len(a.Probes) != 1 || a.Probes[0].Open != 1 || a.Probes[0].OpenID != "a9" || a.Possible != 0 {
		t.Fatalf("%+v", a)
	}
}

// A pattern two outside devices repeat after a day is a question. It stays one
// when one of them goes on to scan the host.
func TestScanKeepsRepeatedPatternsOpen(t *testing.T) {
	s, h := setup(t)
	strictSizes(t, s, nil)
	at := time.Now().UTC().Add(-time.Hour)
	outside := func(ev events.Event, ip string) events.Event { ev.ClientIP = ip; return ev }
	s.Events().Add(outside(ruleHit("x1", "GET", "/search", at.Add(-25*time.Hour), 941100, "ARGS:q"), "203.0.113.5"))
	for _, ev := range securityTest("a", at)[:6] {
		s.Events().Add(outside(ev, "203.0.113.6"))
	}
	var a decisionActivity
	if w := call(h, "GET", "/ui/api/decision-activity", "", "trusted", ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &a) != nil {
		t.Fatal(w.Code, w.Body)
	}
	if a.Possible != 1 || len(a.Probes) != 1 || a.Probes[0].Open != 1 || a.Probes[0].OpenID != "a1" {
		t.Fatalf("%+v", a)
	}
}

// A request that a test decision covers cannot be decided for all devices on
// the side: another device with the same request is still asked about.
func TestTestRequestIsNoPatternDecision(t *testing.T) {
	s, h := setup(t)
	strictSizes(t, s, nil)
	at := time.Now().UTC().Add(-time.Hour)
	for _, ev := range securityTest("a", at) {
		s.Events().Add(ev)
	}
	other := ruleHit("b1", "GET", "/search", at.Add(time.Minute), 941100, "ARGS:q")
	other.ClientIP = "192.168.1.9"
	s.Events().Add(other)
	post := func(body string) int {
		t.Helper()
		return call(h, "POST", "/ui/api/events/keep", body, "trusted", "trusted").Code
	}
	if c := post(fmt.Sprintf(`{"id":"a1","keep":true,"scan":true,"until":%q}`, at.Add(2800*time.Millisecond).Format(time.RFC3339Nano))); c != 200 {
		t.Fatal(c)
	}
	for _, body := range []string{`{"id":"a1","keep":true}`, `{"id":"a1","keep":false}`} {
		if c := post(body); c != 409 {
			t.Errorf("%s: %d", body, c)
		}
	}
	var a decisionActivity
	if w := call(h, "GET", "/ui/api/decision-activity", "", "trusted", ""); json.Unmarshal(w.Body.Bytes(), &a) != nil || a.Possible != 1 || len(a.Probes) != 0 {
		t.Fatalf("%+v", a)
	}
}

// Only tests with open requests belong to the task: a newer one that the
// current settings would let pass is neither counted nor decided.
func TestAllowedTestIsNotPartOfTheTask(t *testing.T) {
	s, h := setup(t)
	at := time.Now().UTC().Add(-time.Hour)
	run := func(prefix, id string, at time.Time) (out []events.Event) {
		for i, x := range []struct {
			rule  int
			field string
		}{{942100, "ARGS:q"}, {930120, "ARGS:q"}, {932160, "ARGS:q"}, {941100, "ARGS:q"}} {
			out = append(out, ruleHit(fmt.Sprint(prefix, i), "POST", fmt.Sprintf("/area%c/%s", 'a'+i, id), at.Add(time.Duration(i)*100*time.Millisecond), x.rule, x.field))
		}
		return out
	}
	older, newer := run("o", "1111111", at), run("n", "2222222", at.Add(20*time.Minute))
	strictSizes(t, s, func(c *config.Config) {
		for _, ev := range newer {
			c.Exceptions = append(c.Exceptions, config.Exception{ID: "x-" + ev.ID, RuleID: ev.Matches[0].RuleID, Host: ev.Host, ExactHost: true, Method: ev.Method, Path: ev.Path,
				Argument: "q", Reason: "test", CreatedAt: at, ExpiresAt: time.Now().Add(24 * time.Hour)})
		}
	})
	for _, ev := range append(older, newer...) {
		s.Events().Add(ev)
	}
	var a decisionActivity
	if w := call(h, "GET", "/ui/api/decision-activity", "", "trusted", ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &a) != nil {
		t.Fatal(w.Code, w.Body)
	}
	if len(a.Probes) != 1 || a.Probes[0].Runs != 1 || a.Probes[0].Open != 4 || a.Probes[0].OpenID != "o3" || !a.Probes[0].Last.Equal(older[3].Time) {
		t.Fatalf("%+v", a.Probes)
	}
}
