package attackgate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/engine/coraza"
	"zoraxy-waf-plugin/internal/profiles"
)

var shared *coraza.Engine

func TestMain(m *testing.M) {
	var err error
	shared, err = coraza.New([]int{1}, 5)
	if err != nil {
		panic(err)
	}
	code := m.Run()
	shared.Close()
	os.Exit(code)
}

// Every bundled profile: each excluded rule belongs to the attack class its
// line names, the other classes still block in that field, and a class loses
// all its detection only with an explicit accepted_blind_spot.
func TestProfileSecurityGate(t *testing.T) {
	g, err := New(shared)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles.All() {
		found, err := g.Check(context.Background(), p, nil)
		if err != nil {
			t.Fatal(p.ID, err)
		}
		for _, f := range found {
			t.Errorf("%s: %s rules=%v", p.ID, f, f.Rules)
		}
	}
}

func notes(lines ...profiles.Exception) profiles.Profile {
	return profiles.Profile{SchemaVersion: 1, ID: "notes", Name: "Notes", Version: 2, Methods: []byte(`"website"`), Exceptions: lines}
}

func sqliLine(rules ...int) profiles.Exception {
	return profiles.Exception{Method: "POST", Path: "/api/notes", Argument: "json.text", TargetClass: "sqli", Rules: rules, Reason: "Notes quote SQL"}
}

// The attack an infiltration aims at: each version adds a harmless-looking
// handful of SQL rules to one field; only together do they switch off every
// SQL injection detection there. Each step alone passes, the sum is refused.
func TestCommunitySlicesCannotBlindAField(t *testing.T) {
	steps := []profiles.Exception{sqliLine(942100), sqliLine(942190, 942270, 942360), sqliLine(942160, 942350, 942540)}
	for i, line := range steps {
		if err := CheckCommunity(context.Background(), notes(line), []profiles.Exception{line}); err != nil {
			t.Fatalf("step %d alone must pass: %v", i+1, err)
		}
	}
	err := CheckCommunity(context.Background(), notes(steps...), steps)
	var refused ErrRefused
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "no SQL injection attack of the test set is blocked any more") {
		t.Fatalf("all steps together must be refused, got %v", err)
	}
	// Lines the plugin already ships count too: a community line that adds the
	// last rules to a field the bundled lines already narrowed is refused.
	bundled := notes(steps[0], steps[1])
	if err := CheckCommunity(context.Background(), notes(steps...), []profiles.Exception{steps[2]}); err == nil {
		t.Fatalf("the last step on top of earlier lines must be refused (offer %v)", bundled.Exceptions)
	}
}

// Other attack classes keep blocking in a field that targets SQL injection.
func TestCommunityLineKeepsOtherClasses(t *testing.T) {
	g, err := New(shared)
	if err != nil {
		t.Fatal(err)
	}
	g.Blocking = true
	line := sqliLine(942100, 942190)
	found, err := g.Check(context.Background(), notes(line), nil)
	if err != nil || len(found) != 0 {
		t.Fatalf("a narrow SQL line must pass: %v %v", found, err)
	}
	// A line naming the wrong class cannot hide behind its label: the gate
	// measures what the excluded rules do.
	wrong := profiles.Exception{Method: "POST", Path: "/api/notes", Argument: "json.text", TargetClass: "sqli", Rules: []int{941100, 941110, 941120, 941160, 941170, 941180, 941210, 941390}}
	found, err = g.Check(context.Background(), notes(wrong), nil)
	if err != nil || !slices.ContainsFunc(found, func(f Finding) bool { return f.Class == "xss" && !f.Lost && f.Payload != "" }) {
		t.Fatalf("XSS rules behind an SQL label must be reported: %v %v", found, err)
	}
}

func TestCommunityLineLimits(t *testing.T) {
	secret := profiles.Exception{Method: "POST", Path: "/api/login", Argument: "json.code", TargetClass: profiles.ClassSecret, Rules: []int{942100}, AcceptedBlindSpot: map[string]string{"secret": "random code"}}
	if err := CheckCommunity(context.Background(), notes(secret), []profiles.Exception{secret}); err == nil || !strings.Contains(err.Error(), "out of every rule") || !strings.Contains(err.Error(), "blind spot") {
		t.Fatalf("secret field and blind spot must be refused: %v", err)
	}
	var many []int
	for id := 942100; len(many) < 17; id += 10 {
		many = append(many, id)
	}
	a, b := sqliLine(many[:9]...), sqliLine(many[9:]...)
	if err := CheckCommunity(context.Background(), notes(a, b), []profiles.Exception{a, b}); err == nil || !strings.Contains(err.Error(), "switch off 17 rules in this field, at most 16") {
		t.Fatalf("17 rules in one field across lines must be refused: %v", err)
	}
	if err := CheckCommunity(context.Background(), notes(), nil); err != nil {
		t.Fatalf("nothing added, nothing to refuse: %v", err)
	}
}

// Lines on overlapping path patterns apply to the same request together: a
// line on /api/notes/* and one on /api/notes/new are tested and capped as one.
func TestCommunityOverlappingPathsCountTogether(t *testing.T) {
	wide := sqliLine(942100)
	wide.Path = "/api/notes/*"
	narrow := sqliLine(942160, 942190, 942270, 942350, 942360, 942540)
	narrow.Path = "/api/notes/new"
	for _, line := range []profiles.Exception{wide, narrow} {
		if err := CheckCommunity(context.Background(), notes(line), []profiles.Exception{line}); err != nil {
			t.Fatalf("%s alone must pass: %v", line.Path, err)
		}
	}
	err := CheckCommunity(context.Background(), notes(wide, narrow), []profiles.Exception{wide, narrow})
	if err == nil || !strings.Contains(err.Error(), "POST /api/notes/new json.text: no SQL injection attack of the test set is blocked any more") {
		t.Fatalf("the overlapping lines together must be refused: %v", err)
	}
	var many []int
	for id := 942100; len(many) < 17; id += 10 {
		many = append(many, id)
	}
	a, b, exact := sqliLine(many[:9]...), sqliLine(many[9:]...), sqliLine(many[:9]...)
	a.Path, b.Path, exact.Path = "/api/*/new", "/api/notes/new", "/api/notes/new"
	whole := profiles.Exception{Method: "POST", Path: "/api/notes/new", TargetClass: "sqli", Rules: many[9:]}
	for _, pair := range [][]profiles.Exception{{a, b}, {exact, whole}} {
		if err := CheckCommunity(context.Background(), notes(pair...), pair); err == nil || !strings.Contains(err.Error(), "switch off 17 rules in this field, at most 16") {
			t.Fatalf("17 rules reaching one field through %s and %s must be refused: %v", pair[0].Path, pair[1].Path, err)
		}
	}
}

// A form field is tested as a form field: an exception on "comment" must not
// pass because the test happened to send the attack as JSON.
func TestCommunityFormFieldIsTestedAsForm(t *testing.T) {
	line := sqliLine(942100, 942160, 942190, 942270, 942350, 942360, 942540)
	line.Argument = "comment"
	err := CheckCommunity(context.Background(), notes(line), []profiles.Exception{line})
	if err == nil || !strings.Contains(err.Error(), "POST /api/notes comment: no SQL injection attack of the test set is blocked any more") {
		t.Fatalf("a form field without SQL detection must be refused: %v", err)
	}
	if err := CheckCommunity(context.Background(), notes(), []profiles.Exception{line}); err == nil || !strings.Contains(err.Error(), "not part of the offer") {
		t.Fatalf("a line outside the offer must be refused: %v", err)
	}
}

// A blind spot a shipped line declares excuses only what the shipped lines lose
// themselves: community lines cannot use it to take the rest of the class away.
func TestCommunityCannotUseAShippedBlindSpot(t *testing.T) {
	shipped := profiles.Exception{Method: "POST", Path: "/api/notes", Argument: "json.text", TargetClass: "xss", Rules: []int{941100, 942100}, Reason: "Notes hold markup", AcceptedBlindSpot: map[string]string{"sqli": "Rule 942100 also matches markup."}}
	line := sqliLine(942160, 942190, 942270, 942350, 942360, 942540)
	err := CheckCommunity(context.Background(), notes(shipped, line), []profiles.Exception{line})
	if err == nil || !strings.Contains(err.Error(), "POST /api/notes json.text: no SQL injection attack of the test set is blocked any more") {
		t.Fatalf("community lines finishing a shipped blind spot must be refused: %v", err)
	}
}

// A wider community pattern on top of a shipped field is tested at the shipped
// field's address, and two community patterns that cross (neither contains the
// other) are tested where both apply.
func TestCommunityPatternsAreTestedWhereTheyMeet(t *testing.T) {
	rest := []int{942160, 942190, 942270, 942350, 942360, 942540}
	shipped := sqliLine(942100)
	wide := sqliLine(rest...)
	wide.Path = "/api/*"
	if err := CheckCommunity(context.Background(), notes(wide), []profiles.Exception{wide}); err != nil {
		t.Fatalf("the wide line alone must pass: %v", err)
	}
	err := CheckCommunity(context.Background(), notes(shipped, wide), []profiles.Exception{wide})
	if err == nil || !strings.Contains(err.Error(), "POST /api/notes json.text: no SQL injection attack of the test set is blocked any more") {
		t.Fatalf("a wide community line finishing a shipped field must be refused: %v", err)
	}
	a, b := sqliLine(942100), sqliLine(rest...)
	a.Path, b.Path = "/api/*/new", "/api/notes/*"
	err = CheckCommunity(context.Background(), notes(a, b), []profiles.Exception{a, b})
	if err == nil || !strings.Contains(err.Error(), "POST /api/notes/new json.text: no SQL injection attack of the test set is blocked any more") {
		t.Fatalf("crossing patterns must be tested where both apply: %v", err)
	}
}

// Field patterns count the way the engine matches them: json.*.title and
// json.data.title both reach json.data.title, so their rules add up for the cap.
func TestCommunityFieldPatternsCountTogether(t *testing.T) {
	var many []int
	for id := 942100; len(many) < 18; id += 10 {
		many = append(many, id)
	}
	a, b := sqliLine(many[:9]...), sqliLine(many[9:]...)
	a.Argument, b.Argument = "json.*.title", "json.data.title"
	err := CheckCommunity(context.Background(), notes(a, b), []profiles.Exception{a, b})
	if err == nil || !strings.Contains(err.Error(), "POST /api/notes json.data.title: community lines switch off 18 rules in this field, at most 16") {
		t.Fatalf("18 rules reaching json.data.title through two patterns must be refused: %v", err)
	}
}

// Three lines can meet where no two of them do: /api/*/*, /api/notes/* and
// /api/*/new apply together only at /api/notes/new, and json.*.*.text,
// json.data.*.text and json.*.title.text together only at json.data.title.text.
// The test closes the patterns under intersection, so it sends a request
// exactly there.
func TestCommunityThreeLinesAreTestedWhereAllMeet(t *testing.T) {
	l1, l2, c := sqliLine(942100), sqliLine(942190, 942270, 942360), sqliLine(942160, 942350, 942540)
	l1.Path, l2.Path, c.Path = "/api/notes/*", "/api/*/new", "/api/*/*"
	for _, pair := range [][]profiles.Exception{{l1, c}, {l2, c}} {
		if err := CheckCommunity(context.Background(), notes(pair...), []profiles.Exception{c}); err != nil {
			t.Fatalf("each pair alone must pass: %v", err)
		}
	}
	err := CheckCommunity(context.Background(), notes(l1, l2, c), []profiles.Exception{c})
	if err == nil || !strings.Contains(err.Error(), "POST /api/notes/new json.text: no SQL injection attack of the test set is blocked any more") {
		t.Fatalf("three paths meeting at one address must be tested there: %v", err)
	}
}

func TestCommunityThreeFieldPatternsAreTestedWhereAllMeet(t *testing.T) {
	f1, f2, fc := sqliLine(942100), sqliLine(942190, 942270, 942360), sqliLine(942160, 942350, 942540)
	f1.Argument, f2.Argument, fc.Argument = "json.data.*.text", "json.*.title.text", "json.*.*.text"
	for _, pair := range [][]profiles.Exception{{f1, fc}, {f2, fc}} {
		if err := CheckCommunity(context.Background(), notes(pair...), []profiles.Exception{fc}); err != nil {
			t.Fatalf("each pair of field patterns alone must pass: %v", err)
		}
	}
	err := CheckCommunity(context.Background(), notes(f1, f2, fc), []profiles.Exception{fc})
	if err == nil || !strings.Contains(err.Error(), "POST /api/notes json.data.title.text: no SQL injection attack of the test set is blocked any more") {
		t.Fatalf("three field patterns meeting at one field must be tested there: %v", err)
	}
}

// A line that overlaps more lines than the test can send requests for is
// refused instead of being tested only partly.
func TestCommunityLineWithTooManyOverlapsIsRefused(t *testing.T) {
	c := sqliLine(942100)
	c.Path = "/api/*/*/*/*/*/*/*/end"
	lines := []profiles.Exception{c}
	for i := 0; i < 7; i++ {
		segs := []string{"", "api", "*", "*", "*", "*", "*", "*", "*", "end"}
		segs[2+i] = fmt.Sprintf("v%d", i)
		l := sqliLine(942190)
		l.Path = strings.Join(segs, "/")
		lines = append(lines, l)
	}
	err := CheckCommunity(context.Background(), notes(lines...), []profiles.Exception{c})
	var refused ErrRefused
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "overlaps too many other lines") {
		t.Fatalf("a line with 128 overlapping combinations must be refused: %v", err)
	}
}

// The test requests of one entry are bounded, so the plugin's time budget and
// the maintainer tool reach the same verdict: an entry that needs more is
// refused as a whole, also when each line alone stays under the bound.
func TestCommunityEntryWithTooManyTestRequestsIsRefused(t *testing.T) {
	var lines, added []profiles.Exception
	for k := 0; k < 5; k++ {
		c := sqliLine(942100)
		c.Path = fmt.Sprintf("/api/*/*/*/*/*/end%d", k)
		lines, added = append(lines, c), append(added, c)
		for i := 0; i < 5; i++ {
			segs := []string{"*", "*", "*", "*", "*"}
			segs[i] = fmt.Sprintf("v%d", i)
			l := sqliLine(942190)
			l.Path = "/api/" + strings.Join(segs, "/") + fmt.Sprintf("/end%d", k)
			lines = append(lines, l)
		}
	}
	err := CheckCommunity(context.Background(), notes(lines...), added)
	var refused ErrRefused
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "more than 128 test requests") {
		t.Fatalf("an entry needing 160 test requests must be refused: %v", err)
	}
}

// A whole-request line is probed in a field no line names: a shipped line on
// the field q must not count as lost protection at the whole-request request.
func TestCommunityWholeRequestProbeUsesAnUnnamedField(t *testing.T) {
	q := profiles.Exception{Method: "GET", Path: "/search", Argument: "q", TargetClass: "sqli", Rules: []int{942100}, Reason: "Search quotes SQL"}
	whole := profiles.Exception{Method: "GET", Path: "/search", TargetClass: "protocol", Rules: []int{920420}, Reason: "Search clients send plain text"}
	if err := CheckCommunity(context.Background(), notes(q), nil); err != nil {
		t.Fatalf("the shipped line alone: %v", err)
	}
	if err := CheckCommunity(context.Background(), notes(q, whole), []profiles.Exception{whole}); err != nil {
		t.Fatalf("a harmless whole-request line beside a shipped q line must pass: %v", err)
	}
}

// Coraza compares the field names of exclusions in lower case, so lines whose
// field names differ only in case switch off rules in one field: they count
// together.
func TestCommunityFieldCaseVariantsCountTogether(t *testing.T) {
	var many []int
	for id := 942100; len(many) < 18; id += 10 {
		many = append(many, id)
	}
	a, b := sqliLine(many[:9]...), sqliLine(many[9:]...)
	a.Argument, b.Argument = "json.title", "json.Title"
	err := CheckCommunity(context.Background(), notes(a, b), []profiles.Exception{a, b})
	if err == nil || !strings.Contains(err.Error(), "community lines switch off 18 rules in this field, at most 16") {
		t.Fatalf("18 rules reaching one field under two spellings must be refused: %v", err)
	}
}

// An app whose shipped exclusions come from a CRS package is tested with that
// package switched on, as the plugin runs it on the host.
func TestCommunityTestRunsWithTheAppsCRSPackage(t *testing.T) {
	wp, ok := profiles.Get("wordpress")
	if !ok || wp.CRSPlugin == "" {
		t.Fatal("the WordPress profile ships a CRS exclusion package")
	}
	var used []string
	orig := newTestEngine
	t.Cleanup(func() { newTestEngine = orig })
	newTestEngine = func(pkg string) (engine.Engine, error) {
		used = append(used, pkg)
		return orig(pkg)
	}
	line := sqliLine(942100)
	p := notes(line)
	p.CRSPlugin = wp.CRSPlugin
	if err := CheckCommunity(context.Background(), p, []profiles.Exception{line}); err != nil {
		t.Fatal(err)
	}
	if len(used) != 1 || used[0] != wp.CRSPlugin {
		t.Fatalf("the attack test must run with the package %s: %v", wp.CRSPlugin, used)
	}
}
