package config

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
	"zoraxy-waf-plugin/internal/pathscope"
	"zoraxy-waf-plugin/internal/profiles"
)

func TestSegmentPlaceholders(t *testing.T) {
	for _, tc := range []struct {
		pattern, path string
		want          bool
	}{
		{"/a/*/b", "/a/x/b", true}, {"/a/*/b", "/a/b", false}, {"/a/*/b", "/a//b", false},
		{"/a/*/b", "/a/x/y/b", false}, {"/a/*/b", "/a/x/b/c", false}, {"/a/*/b", "/a/x/b/", false},
		{"/a/*/b", "/a/%2F/b", false}, {"/a/*/b", "/a/../b", false}, {"/a/*/b", "/a/./b", false},
		{"/a/*/b", "/A/x/b", false}, {"/a/*/b", "/a/x/b?q=1", false},
		{"/a/[x]+.(y)/*/b", "/a/[x]+.(y)/z/b", true}, {"/a/[x]+.(y)/*/b", "/a/xxay/z/b", false},
		{"/a/*/b/*", "/a/x/b/", true}, {"/a/*/b/*", "/a/x/b/c/d", true},
		{"/a/*/b", "/a/" + strings.Repeat("x", 100000) + "/b", true},
	} {
		e := Exception{Host: "app.example", PathSyntax: 2, Path: tc.pattern}
		if got := e.MatchesScope("app.example", "", "GET", tc.path); got != tc.want {
			t.Errorf("%q / %.120q got %v", tc.pattern, tc.path, got)
		}
	}
}
func TestPlaceholderPersistenceAndProfiles(t *testing.T) {
	c := Default()
	now := time.Now().UTC()
	c.Exceptions = []Exception{{ID: "segments", Host: "app.example", RuleID: 942100, Method: "GET", Path: "/a/*/b", Argument: "q", Reason: "test", CreatedAt: now, NoExpiry: true}}
	file := filepath.Join(t.TempDir(), "config.json")
	if err := Save(file, c); err != nil {
		t.Fatal(err)
	}
	got, err := Load(file)
	if err != nil || len(got.Exceptions) != 1 || got.Exceptions[0].Path != c.Exceptions[0].Path {
		t.Fatalf("reload: %+v %v", got.Exceptions, err)
	}
	if err := AppendHistory(filepath.Dir(file), HistoryEntry{Revision: 7, Time: now, Snapshot: c}); err != nil {
		t.Fatal(err)
	}
	hist, err := Snapshot(filepath.Dir(file), 7)
	if err != nil || len(hist.Exceptions) != 1 {
		t.Fatalf("history lost placeholder: %+v %v", hist.Exceptions, err)
	}
	p, _ := profiles.Get("mattermost")
	p.Exceptions[0].Path = "/a/*/b"
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
}
func TestLegacyPathIdentity(t *testing.T) {
	patterns := []string{"/", "/*", "/a", "/a/", "/a*", "/a/*", "/a/[x]+"}
	for _, p := range profiles.All() {
		for _, e := range p.Exceptions {
			patterns = append(patterns, e.Path)
		}
	}
	for _, pattern := range patterns {
		for _, path := range []string{"", "/", "/a", "/a/", "/a/b/c", pattern, strings.TrimSuffix(pattern, "*") + "x/y", strings.TrimSuffix(pattern, "*") + "?q=1"} {
			old := path == pattern
			if strings.HasSuffix(pattern, "*") {
				old = strings.HasPrefix(path, strings.TrimSuffix(pattern, "*"))
			}
			e := Exception{Host: "app.example", PathSyntax: 2, Path: pattern}
			if e.MatchesScope("app.example", "", "GET", path) != old {
				t.Fatalf("legacy changed: %q %q", pattern, path)
			}
		}
	}
}
func FuzzSegmentPlaceholders(f *testing.F) {
	f.Add("/a/*/b", "/a/x/b")
	f.Add("/x/*/y/*", "/x/z/y/z")
	f.Fuzz(func(t *testing.T, pattern, path string) {
		if len(pattern) > 1024 || len(path) > 100000 {
			return
		}
		e := Exception{Host: "app.example", PathSyntax: 2, Path: pattern}
		got := e.MatchesScope("app.example", "", "GET", path)
		if pathscope.Valid(pattern) && utf8.ValidString(pattern) && utf8.ValidString(path) {
			chunks := strings.Split(pattern, "*")
			rx := "(?s)^"
			for i, s := range chunks {
				rx += regexp.QuoteMeta(s)
				if i < len(chunks)-1 {
					if i == len(chunks)-2 && chunks[i+1] == "" {
						rx += ".*"
					} else {
						rx += "([^/]+)"
					}
				}
			}
			matches := regexp.MustCompile(rx + "$").FindStringSubmatch(path)
			reference := matches != nil
			if reference {
				for _, segment := range matches[1:] {
					s := strings.ToLower(segment)
					if s == "." || s == ".." || strings.Contains(s, "%2f") || strings.Contains(s, "%5c") || strings.Contains(s, "%2e") {
						reference = false
					}
				}
			}
			if got != reference {
				t.Fatalf("pattern %q path %.120q: got %v want %v", pattern, path, got, reference)
			}
		}
	})
}
