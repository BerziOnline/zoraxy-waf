package pathscope

import "testing"

func TestInvalidPartialStars(t *testing.T) {
	for _, p := range []string{"/a/**", "/a/x*/b", "/a/*x/b", "/a/*/b*"} {
		if Valid(p) {
			t.Errorf("invalid pattern accepted: %q", p)
		}
	}
	for _, p := range []string{"/a*", "/a/*", "/a/*/b", "/a/*/b/*"} {
		if !Valid(p) {
			t.Errorf("valid pattern rejected: %q", p)
		}
	}
}
func TestCovers(t *testing.T) {
	for _, v := range []struct {
		exception, finding string
		want               bool
	}{
		{"/download*", "/download/file", true}, {"/download*", "/downloads", true},
		{"/a/*/b", "/a/*/b", true}, {"/a/*", "/a/*/b", true}, {"/a/x/b", "/a/*/b", false},
		{"/a/*/b", "/a/*/b/c", false}, {"/a/*/b", "/a/*/c", false}, {"/a/*/b", "/a/x/b", true},
		{"/a/*/b", "/a//b", false}, {"/a/*", "/a", false}, {"/a*", "/anything", true},
	} {
		if Covers(v.exception, v.finding) != v.want {
			t.Errorf("%q %q", v.exception, v.finding)
		}
	}
}
