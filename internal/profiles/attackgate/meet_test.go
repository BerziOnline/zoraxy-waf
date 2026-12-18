package attackgate

import (
	"testing"

	"zoraxy-waf-plugin/internal/profiles"
)

// The meet of two patterns is again a pattern: exactly the places both apply.
func TestMeetPath(t *testing.T) {
	for _, c := range []struct{ a, b, want string }{
		{"/api/notes", "/api/notes", "/api/notes"},
		{"/api/*/new", "/api/notes/*", "/api/notes/new"},
		{"/api/*", "/api/notes/new", "/api/notes/new"},
		{"/api/*/*", "/api/*/new", "/api/*/new"},
		{"/api/*/*", "/api/notes/*", "/api/notes/*"},
		{"/api/*", "/api/*/x", "/api/*/x"},
		{"/api/*/*", "/api/*/*", "/api/*/*"},
		{"/api/*/new", "/api/*/old", ""},
		{"/api/notes", "/api/notes/new", ""},
		{"/a/*/b/*", "/a/x/*/y", "/a/x/b/y"},
	} {
		got, ok := meetPath(c.a, c.b)
		if c.want == "" && ok || c.want != "" && (!ok || got != c.want) {
			t.Errorf("meetPath(%q, %q) = %q %v, want %q", c.a, c.b, got, ok, c.want)
		}
	}
	for _, c := range []struct{ a, b, want string }{
		{"json.*.title", "json.data.*", "json.data.title"},
		{"json.*.title", "json.data.name", ""},
		{"json.*.Title", "json.Data.title", "json.data.title"},
		{"items[*][name]", "items[data][*]", "items[data][name]"},
		{"json.*.*.text", "json.*.title.text", "json.*.title.text"},
		{"json.*.title", "json.data", ""},
	} {
		got, ok := meetField(c.a, c.b)
		if c.want == "" && ok || c.want != "" && (!ok || got != c.want) {
			t.Errorf("meetField(%q, %q) = %q %v, want %q", c.a, c.b, got, ok, c.want)
		}
	}
}

// A star is filled with a name no line uses literally: a line on /api/x7/new
// json.x7.text must not be in force at every request a line on /api/*/new
// json.*.text is tested with, because real requests elsewhere lack it.
func TestPointsFillStarsWithAnUnusedName(t *testing.T) {
	c, x := sqliLine(942100), sqliLine(942190)
	c.Path, c.Argument = "/api/*/new", "json.*.text"
	x.Path, x.Argument = "/api/x7/new", "json.x7.text"
	pts, err := points(notes(c, x), []profiles.Exception{c})
	if err != nil {
		t.Fatal(err)
	}
	alone, together := false, false
	for _, pt := range pts {
		if !applies(c, pt.method, pt.addr) || !reaches(c, pt.field) {
			t.Fatalf("a point of c where c is not in force: %+v", pt)
		}
		in := applies(x, pt.method, pt.addr) && reaches(x, pt.field)
		alone, together = alone || !in, together || in
	}
	if !alone || !together {
		t.Fatalf("c must be tested without x and with x (alone=%v together=%v): %+v", alone, together, pts)
	}
}
