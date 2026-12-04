package alerts

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type receiver struct {
	mu     sync.Mutex
	bodies []string
	auth   []string
	status int
}

func (r *receiver) handler(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.bodies = append(r.bodies, string(b))
	r.auth = append(r.auth, req.Header.Get("Authorization"))
	r.mu.Unlock()
	if r.status != 0 {
		w.WriteHeader(r.status)
	}
}

func (r *receiver) count() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.bodies) }

func TestBurstCooldownAndFormats(t *testing.T) {
	rc := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(rc.handler))
	defer srv.Close()
	clock := time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
	n := New("waf-test", func() time.Time { return clock })
	s := Defaults()
	s.Enabled, s.BurstCount, s.BurstWindowMin, s.CooldownMin = true, 10, 5, 30
	s.Sinks = []Sink{{ID: "a", Name: "json", Format: "json", URL: srv.URL, Token: "tok"}, {ID: "b", Name: "chat", Format: "text", URL: srv.URL}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	n.Apply(s)
	probe := Probe{EngineOK: true}
	n.Tick(context.Background(), probe) // baseline sample
	for i := 0; i < 9; i++ {
		n.RecordAttack(true)
	}
	clock = clock.Add(time.Minute)
	n.Tick(context.Background(), probe)
	if rc.count() != 0 {
		t.Fatalf("9 attacks must not trigger a burst of 10, got %d deliveries", rc.count())
	}
	n.RecordAttack(true)
	clock = clock.Add(time.Minute)
	n.Tick(context.Background(), probe)
	if rc.count() != 2 {
		t.Fatalf("burst must reach both sinks, got %d", rc.count())
	}
	var a Alert
	if err := json.Unmarshal([]byte(rc.bodies[0]), &a); err != nil || a.Key != "burst" || a.Severity != "critical" || a.Source != "waf-test" || a.Fields["attacks"] != "10" {
		t.Fatalf("json sink payload wrong: %s %v", rc.bodies[0], err)
	}
	if rc.auth[0] != "Bearer tok" || rc.auth[1] != "" {
		t.Fatalf("bearer token must only go to the sink that has one: %v", rc.auth)
	}
	if !strings.Contains(rc.bodies[1], `"text":"**waf-test – Attack burst** (critical)`) {
		t.Fatalf("text sink payload wrong: %s", rc.bodies[1])
	}
	// Still bursting 10 minutes later: cooldown (30 min) suppresses.
	for i := 0; i < 20; i++ {
		n.RecordAttack(true)
	}
	clock = clock.Add(10 * time.Minute)
	n.Tick(context.Background(), probe)
	if rc.count() != 2 {
		t.Fatalf("cooldown must suppress the repeat, got %d", rc.count())
	}
	clock = clock.Add(25 * time.Minute)
	for i := 0; i < 20; i++ {
		n.RecordAttack(true)
	}
	clock = clock.Add(time.Minute)
	n.Tick(context.Background(), probe)
	if rc.count() != 4 {
		t.Fatalf("after the cooldown a new burst must alert again, got %d", rc.count())
	}
	st := n.Stats()
	if st.Sent != 4 || st.Failed != 0 || st.LastError != "" {
		t.Fatalf("stats wrong: %+v", st)
	}
}

func TestEngineTransitionsExceptionsAndFailures(t *testing.T) {
	rc := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(rc.handler))
	defer srv.Close()
	clock := time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
	n := New("waf", func() time.Time { return clock })
	s := Defaults()
	s.Enabled, s.ExceptionExpiryDays = true, 3
	s.Sinks = []Sink{{ID: "a", Name: "json", Format: "json", URL: srv.URL}}
	n.Apply(s)
	n.Tick(context.Background(), Probe{EngineOK: true})
	if rc.count() != 0 {
		t.Fatal("a healthy engine on the first probe must not alert")
	}
	n.Tick(context.Background(), Probe{EngineOK: false, EngineDetail: "rules failed to compile"})
	n.Tick(context.Background(), Probe{EngineOK: false, EngineDetail: "rules failed to compile"})
	if rc.count() != 1 || !strings.Contains(rc.bodies[0], "Engine unhealthy") || !strings.Contains(rc.bodies[0], "rules failed to compile") {
		t.Fatalf("unhealthy transition must alert exactly once: %d %v", rc.count(), rc.bodies)
	}
	n.Tick(context.Background(), Probe{EngineOK: true})
	if rc.count() != 2 || !strings.Contains(rc.bodies[1], "Engine recovered") {
		t.Fatalf("recovery must alert: %d", rc.count())
	}
	ex := map[string]Expiring{"x1": {Label: "rule 941100 on shop.example /search", ExpiresAt: clock.Add(40 * time.Hour)}, "x2": {Label: "far", ExpiresAt: clock.Add(10 * 24 * time.Hour)}}
	n.Tick(context.Background(), Probe{EngineOK: true, Exceptions: ex})
	if rc.count() != 3 || !strings.Contains(rc.bodies[2], `"exception":"x1"`) || !strings.Contains(rc.bodies[2], "40 hours") {
		t.Fatalf("only the exception inside the window must alert: %d %v", rc.count(), rc.bodies[2:])
	}
	n.Tick(context.Background(), Probe{EngineOK: true, Exceptions: ex})
	if rc.count() != 3 {
		t.Fatal("exception warning must respect the cooldown")
	}
	// Past the cooldown it stays silent: one warning when the exception
	// enters the window, one more on its last day, not one per cooldown.
	clock = clock.Add(2 * time.Hour)
	n.Tick(context.Background(), Probe{EngineOK: true, Exceptions: ex})
	if rc.count() != 3 {
		t.Fatalf("an exception warning repeats only on the last day: %d", rc.count())
	}
	clock = clock.Add(17 * time.Hour) // 21 hours left
	n.Tick(context.Background(), Probe{EngineOK: true, Exceptions: ex})
	n.Tick(context.Background(), Probe{EngineOK: true, Exceptions: ex})
	if rc.count() != 4 || !strings.Contains(rc.bodies[3], "21 hours") {
		t.Fatalf("last-day warning once: %d", rc.count())
	}
	rc.mu.Lock()
	rc.bodies = rc.bodies[:3] // keep the counts below
	rc.mu.Unlock()
	// Receiver failure: counted, shown, never retried.
	rc.status = 500
	if err := n.Test(context.Background()); err == nil || !strings.Contains(err.Error(), "answered 500") {
		t.Fatalf("test alert must report the receiver error, got %v", err)
	}
	if st := n.Stats(); st.Failed != 1 || !strings.Contains(st.LastError, "json: receiver answered 500") {
		t.Fatalf("failure stats wrong: %+v", st)
	}
	// Disabled: nothing is sent, counters still work (free when off).
	s.Enabled = false
	s.Sinks = nil
	n.Apply(s)
	rc.status = 0
	for i := 0; i < 1000; i++ {
		n.RecordAttack(true)
	}
	clock = clock.Add(time.Minute)
	n.Tick(context.Background(), Probe{EngineOK: false})
	if rc.count() != 4 {
		t.Fatalf("disabled alerts must not deliver, got %d", rc.count())
	}
}

func TestValidateAndPublic(t *testing.T) {
	s := Defaults()
	if err := s.Validate(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
	s.Enabled = true
	if err := s.Validate(); err == nil {
		t.Fatal("enabled without sink must fail")
	}
	s.Sinks = []Sink{{ID: "a", Format: "json", URL: "ftp://x"}}
	if err := s.Validate(); err == nil {
		t.Fatal("non-http url must fail")
	}
	s.Sinks = []Sink{{ID: "a", Format: "json", URL: "https://x", Token: "secret"}, {ID: "a", Format: "text", URL: "https://y"}}
	if err := s.Validate(); err == nil {
		t.Fatal("duplicate sink id must fail")
	}
	s.Sinks = s.Sinks[:1]
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if p := s.Public(); p.Sinks[0].Token != "stored" || s.Sinks[0].Token != "secret" {
		t.Fatalf("Public must mask tokens without touching the original: %+v %+v", p, s)
	}
	s.BurstCount = 0 // attack-burst alerts off, the other alerts stay
	if err := s.Validate(); err != nil {
		t.Fatalf("burst 0 = off must validate: %v", err)
	}
	s.BurstCount = -1
	if err := s.Validate(); err == nil {
		t.Fatal("negative burst count must fail")
	}
}

// Wordfence-style: the burst compares with the usual rate, says who, what,
// where and whether anything got through, and tells when it is over.
func TestBurstAgainstTheUsualRate(t *testing.T) {
	rc := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(rc.handler))
	defer srv.Close()
	clock := time.Date(2026, 11, 5, 16, 30, 0, 0, time.UTC)
	n := New("waf-test", func() time.Time { return clock })
	s := Defaults()
	s.Enabled, s.BurstCount, s.CooldownMin = true, 10, 30
	s.Sinks = []Sink{{ID: "c", Name: "chat", Format: "text", URL: srv.URL}}
	n.Apply(s)
	var since time.Time
	burst := Burst{Sampled: 60, DistinctIPs: 3, IPs: []Top{{"203.0.113.7 (UA)", 55}, {"198.51.100.2", 3}, {"192.0.2.9", 2}},
		Types: []Top{{"SQL injection", 58}, {"Cross-site scripting (XSS)", 2}}, Targets: []Top{{"shop.example POST /wp-comments-post.php, field comment_parent", 55}}}
	probe := Probe{EngineOK: true, UsualKnown: true, UsualPerHour: 60, Burst: func(t time.Time) Burst { since = t; return burst }}
	passed := 0 // of the next attacks, how many were not blocked
	tick := func(attacks int, d time.Duration) {
		for i := 0; i < attacks; i++ {
			n.RecordAttack(i >= passed)
		}
		clock = clock.Add(d)
		n.Tick(context.Background(), probe)
	}
	tick(0, 0)
	tick(20, time.Minute) // 20 in the window, usual 10: below 5×
	if rc.count() != 0 {
		t.Fatal("twice the usual rate must not alert")
	}
	tick(40, time.Minute) // 60: at least 5× the usual 10
	if rc.count() != 1 {
		t.Fatalf("want one alert, got %d", rc.count())
	}
	var body map[string]string
	json.Unmarshal([]byte(rc.bodies[0]), &body)
	for _, want := range []string{"Attack rate higher than usual", "60 attacks in the last 10 minutes, usually about 10 (6× as many).", "Blocked 60 · not blocked 0.",
		"Sources: `203.0.113.7 (UA)` 55 · `198.51.100.2` 3 · `192.0.2.9` 2", "Targets: `shop.example POST /wp-comments-post.php, field comment_parent` 55", "To do: All blocked. One IP causes most of it"} {
		if !strings.Contains(body["text"], want) {
			t.Fatalf("alert lacks %q:\n%s", want, body["text"])
		}
	}
	if !since.Equal(clock.Add(-10 * time.Minute)) {
		t.Fatalf("context must cover the window, asked since %v", since)
	}
	tick(0, 11*time.Minute) // a whole window quiet
	if rc.count() != 2 || !strings.Contains(rc.bodies[1], "Attack rate back to usual") || !strings.Contains(rc.bodies[1], "with 60 attacks") {
		t.Fatalf("end notice missing: %v", rc.bodies)
	}
	tick(0, 11*time.Minute)
	if rc.count() != 2 {
		t.Fatal("the end is told once")
	}
	// Without a complete day of history the count alone decides (after the cooldown).
	tick(0, 30*time.Minute)
	probe.UsualKnown = false
	burst.Sampled, burst.Passed, passed = 8, []string{"blog.example"}, 5
	tick(12, time.Minute)
	if rc.count() != 3 || !strings.Contains(rc.bodies[2], "Attack burst") || !strings.Contains(rc.bodies[2], "Blocked 7 · not blocked 5 (reached the app on `blog.example`") ||
		!strings.Contains(rc.bodies[2], "Details from the latest 8 attacks") || !strings.Contains(rc.bodies[2], "check them in Events") {
		t.Fatalf("fixed threshold alert: %v", rc.bodies[2:])
	}
}

// Partial reports preserve accepted counters but return the failed destination.
func TestReportPartialReceiptReturnsError(t *testing.T) {
	ok, bad := &receiver{}, &receiver{status: 500}
	a, b := httptest.NewServer(http.HandlerFunc(ok.handler)), httptest.NewServer(http.HandlerFunc(bad.handler))
	defer a.Close()
	defer b.Close()
	n := New("waf-test", time.Now)
	s := Defaults()
	s.Sinks = []Sink{{ID: "a", Name: "chat", Format: "text", URL: a.URL}, {ID: "b", Name: "hook", Format: "json", URL: b.URL}}
	n.Apply(s)
	if err := n.Report(context.Background(), "Weekly report", "text", nil); err == nil || !strings.Contains(err.Error(), "hook") {
		t.Fatalf("partial receipt must return the failed receiver: %v", err)
	}
	if st := n.Stats(); st.Sent != 1 || st.Failed != 1 || !strings.Contains(st.LastError, "hook") {
		t.Fatalf("the failed receiver shows in the status: %+v", st)
	}
	s.Sinks = s.Sinks[1:]
	n.Apply(s)
	if err := n.Report(context.Background(), "Weekly report", "text", nil); err == nil {
		t.Fatal("no receiver accepted: error")
	}
}

// Engine alerts turned on while the engine is broken: the problem is told.
func TestEngineAlertAfterTurningOn(t *testing.T) {
	rc := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(rc.handler))
	defer srv.Close()
	n := New("waf-test", time.Now)
	s := Defaults()
	s.Enabled, s.EngineHealth = true, false
	s.Sinks = []Sink{{ID: "c", Name: "chat", Format: "text", URL: srv.URL}}
	n.Apply(s)
	n.Tick(context.Background(), Probe{EngineOK: false, EngineDetail: "rules failed to load"})
	if rc.count() != 0 {
		t.Fatal("health alerts are off")
	}
	s.EngineHealth = true
	n.Apply(s)
	n.Tick(context.Background(), Probe{EngineOK: false, EngineDetail: "rules failed to load"})
	if rc.count() != 1 || !strings.Contains(rc.bodies[0], "Engine unhealthy") {
		t.Fatalf("problem not told after turning on: %v", rc.bodies)
	}
}

// A chat receiver can mention someone on warnings; reports stay silent.
func TestMentionOnWarningsOnly(t *testing.T) {
	rc := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(rc.handler))
	defer srv.Close()
	n := New("waf-test", time.Now)
	s := Defaults()
	s.Enabled, s.EngineHealth = true, true
	s.Sinks = []Sink{{ID: "c", Name: "chat", Format: "text", URL: srv.URL, Mention: "@alice"}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	n.Apply(s)
	n.Tick(context.Background(), Probe{EngineOK: false, EngineDetail: "rules failed to load"})
	if err := n.Report(context.Background(), "Weekly report", "text", nil); err != nil {
		t.Fatal(err)
	}
	if rc.count() != 2 || !strings.Contains(rc.bodies[0], `"@alice **waf-test`) || strings.Contains(rc.bodies[1], "@alice") {
		t.Fatalf("mention: %v", rc.bodies)
	}
	s.Sinks[0].Mention = "@a\n@b"
	if s.Validate() == nil {
		t.Fatal("a mention is one line")
	}
}

// A scheduled report retry reaches only the receivers that failed.
func TestReportToSkipsReceiversThatHaveIt(t *testing.T) {
	ok, bad := &receiver{}, &receiver{status: 500}
	a, b := httptest.NewServer(http.HandlerFunc(ok.handler)), httptest.NewServer(http.HandlerFunc(bad.handler))
	defer a.Close()
	defer b.Close()
	n := New("waf-test", time.Now)
	s := Defaults()
	s.Sinks = []Sink{{ID: "a", Name: "chat", Format: "text", URL: a.URL}, {ID: "b", Name: "hook", Format: "json", URL: b.URL}}
	n.Apply(s)
	have := map[string]bool{}
	skip := func(id string) bool { return have[id] }
	sent, err := n.ReportTo(context.Background(), "Weekly report", "text", nil, skip)
	if err == nil || len(sent) != 1 || sent[0] != "a" {
		t.Fatalf("first try: %v %v", sent, err)
	}
	have["a"] = true
	fixed := &receiver{}
	c := httptest.NewServer(http.HandlerFunc(fixed.handler))
	defer c.Close()
	s.Sinks[1].URL = c.URL // the receiver works again
	n.Apply(s)
	sent, err = n.ReportTo(context.Background(), "Weekly report", "text", nil, skip)
	if err != nil || len(sent) != 1 || sent[0] != "b" || ok.count() != 1 || fixed.count() != 1 {
		t.Fatalf("retry must reach only the failed receiver: %v %v ok=%d fixed=%d", sent, err, ok.count(), fixed.count())
	}
	if ids := n.SinkIDs(); len(ids) != 2 {
		t.Fatalf("sink ids %v", ids)
	}
}

// One working receiver never hides a broken one in the delivery status,
// across rounds; the failure clears when that receiver accepts again or is removed.
func TestLastErrorStaysUntilTheReceiverWorks(t *testing.T) {
	ok, bad := &receiver{}, &receiver{status: 500}
	a, b := httptest.NewServer(http.HandlerFunc(ok.handler)), httptest.NewServer(http.HandlerFunc(bad.handler))
	defer a.Close()
	defer b.Close()
	n := New("waf-test", time.Now)
	s := Defaults()
	s.Sinks = []Sink{{ID: "b", Name: "hook", Format: "json", URL: b.URL}, {ID: "a", Name: "chat", Format: "text", URL: a.URL}}
	n.Apply(s)
	n.ReportTo(context.Background(), "r", "text", nil, func(string) bool { return false })
	if e := n.Stats().LastError; !strings.HasPrefix(e, "hook:") {
		t.Fatalf("failure hidden by the later success: %q", e)
	}
	n.ReportTo(context.Background(), "r", "text", nil, func(id string) bool { return id == "b" }) // only the working one
	if e := n.Stats().LastError; !strings.HasPrefix(e, "hook:") {
		t.Fatalf("a later round with only the working receiver cleared the failure: %q", e)
	}
	s.Sinks = append([]Sink{}, s.Sinks...)
	s.Sinks[0].URL = a.URL + "/new" // re-addressed: the old failure is gone until it fails again
	n.Apply(s)
	if e := n.Stats().LastError; e != "" {
		t.Fatalf("a re-addressed receiver keeps its old failure: %q", e)
	}
	s.Sinks[0].URL = b.URL
	n.Apply(s)
	n.ReportTo(context.Background(), "r", "text", nil, func(id string) bool { return id == "a" })
	s.Sinks = s.Sinks[1:] // the broken receiver is removed
	n.Apply(s)
	if e := n.Stats().LastError; e != "" {
		t.Fatalf("a removed receiver still fails: %q", e)
	}
}

// Request values in a chat alert cannot mention anyone or break the format.
func TestBurstAlertQuotesRequestValues(t *testing.T) {
	a := burstAlert(60, 10, 0, false, Burst{Sampled: 60, Blocked: 60, IPs: []Top{{"203.0.113.7", 60}},
		Targets: []Top{{"shop.example GET /@all `x`\n**bold**", 60}}, Types: []Top{{"Scanner", 60}}})
	if !strings.Contains(a.Message, "`shop.example GET /@all x**bold**` 60") || strings.Contains(a.Message, "\n**bold**") {
		t.Fatalf("request values not quoted: %q", a.Message)
	}
	if !strings.Contains(a.Message, "Attack types: Scanner 60") {
		t.Fatalf("own words must stay plain: %q", a.Message)
	}
}
