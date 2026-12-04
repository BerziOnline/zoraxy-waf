package pathscope

import "testing"

func TestInteriorRejectsAmbiguousSegments(t *testing.T) {
	for _, s := range []string{"", ".", "..", "%2f", "%2F", "%5c", "%5C", "%2e", "%2E", "abc%2Fdef", "x%2ey"} {
		if Match("/a/*/b", "/a/"+s+"/b") {
			t.Errorf("interior matched %q", s)
		}
	}
	for _, s := range []string{"abc", "a.b", "normal-name"} {
		if !Match("/a/*/b", "/a/"+s+"/b") {
			t.Errorf("safe segment rejected %q", s)
		}
	}
}
func TestCoverageDoesNotClaimUnmatchedPaths(t *testing.T) {
	for _, segment := range []string{".", "..", "%2f", "%2E", "%5C"} {
		if Covers("/a/*/b", "/a/"+segment+"/b") {
			t.Errorf("claims coverage of %s", segment)
		}
	}
	if !Covers("/a/*/b", "/a/*/b") {
		t.Fatal("symbolic finding no longer covered")
	}
}

func TestRejectASCIIControls(t *testing.T) {
	for c := byte(0); c < 128; c++ {
		if c < 32 || c == 127 {
			if Valid("/a/" + string(c) + "/b") {
				t.Errorf("accepted control %d", c)
			}
			if Valid("/a/" + string(c) + "*") {
				t.Errorf("accepted prefix control %d", c)
			}
		}
	}
}
func TestMigrationIdentity(t *testing.T) {
	for _, pattern := range []string{"/", "/a", "/a/../b", "/a/%2F/b", "/*", "/a/*", "/a*"} {
		for _, path := range []string{"", "/", "/a", "/a/", "/a/x/b", "/a/../b", "/a/./b", "/a/%2F/b", "/a/%5c/b"} {
			want := pattern == path
			if pattern[len(pattern)-1] == '*' {
				prefix := pattern[:len(pattern)-1]
				want = len(path) >= len(prefix) && path[:len(prefix)] == prefix
			}
			if Match(pattern, path) != want {
				t.Errorf("legacy changed %q %q", pattern, path)
			}
		}
	}
}
