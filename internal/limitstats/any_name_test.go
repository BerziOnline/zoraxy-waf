package limitstats

import "testing"

// A wider address covers any one name in its place, nothing else.
func TestAnyNameMatchesOneSegment(t *testing.T) {
	const p = "/photo/albums/{any}/upload"
	for path, want := range map[string]bool{
		"/photo/albums/winter-trip/upload":   true,
		"/photo/albums/summer/upload?x=1":    true,
		"/photo/albums/123/upload":           true,
		"/photo/albums/upload":               false,
		"/photo/albums//upload":              false,
		"/photo/albums/a/b/upload":           false,
		"/photo/albums/a/upload/":            false,
		"/photo/albums/a/stop":               false,
		"/photo/albums/../upload":            false,
		"/photo/albums/%2e%2e/upload":        false,
		"/photo/albums/a%2Fb/upload":         false,
		"/photo/albums/a%5cb/upload":         false,
		"/photo/albums/{any}/upload":         false, // a request cannot name the placeholder
		"/photo/users/winter-trip/upload":    false,
		"/PHOTO/albums/winter-trip/upload":   false,
		"/photo/albums/winter%20trip/upload": true,
	} {
		if got := Match(p, path); got != want {
			t.Errorf("Match(%q) = %v, want %v", path, got, want)
		}
	}
	for pattern, want := range map[string]bool{
		p: true, "/photo/{any}": true, "/photo/{id}/{any}": true, "/api/x": true,
		"/{any}": false, "/{any}/upload": false, "/api/a{any}": false, "/photo/{any}?x": false, "/api/*": false,
	} {
		if got := ValidPattern(pattern); got != want {
			t.Errorf("ValidPattern(%q) = %v, want %v", pattern, got, want)
		}
	}
	if ValidPath(p) || Normalise(p) != "" {
		t.Error("an observed path must never carry the any-name placeholder")
	}
}

func TestCovers(t *testing.T) {
	for _, c := range []struct {
		pattern, other string
		want           bool
	}{
		{"/a/{any}/run", "/a/x/run", true}, {"/a/{any}/run", "/a/{id}/run", true}, {"/a/{any}/run", "/a/{any}/run", true},
		{"/a/{id}/run", "/a/123/run", true}, {"/a/{id}/run", "/a/{any}/run", false}, {"/a/{id}/run", "/a/x/run", false},
		{"/a/123/run", "/a/{id}/run", false}, {"/a/{any}/run", "/a/x/y/run", false}, {"/a/{any}/run", "/a/x%2fy/run", false},
	} {
		if got := Covers(c.pattern, c.other); got != c.want {
			t.Errorf("Covers(%q, %q) = %v", c.pattern, c.other, got)
		}
	}
}
