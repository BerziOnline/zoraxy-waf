package coraza

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// RuleFact describes the files compiled by this engine, not a second rule set.
type RuleFact struct {
	ID         int    `json:"id"`
	Message    string `json:"msg"`
	Severity   string `json:"severity"`
	Paranoia   int    `json:"paranoia"`
	Family     string `json:"family"`
	CAPEC      int    `json:"capec,omitempty"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	SourceLine int    `json:"source_line,omitempty"`
	HasTests   bool   `json:"has_tests"`
	Version    string `json:"version"`
	Targets    string `json:"targets"`
}

//go:embed source-lines.json
var sourceLines []byte

var factsOnce = sync.OnceValues(loadRuleFacts)

// RuleFacts returns a copy so callers cannot change the shared catalogue.
func RuleFacts() (map[int]RuleFact, error) {
	src, err := factsOnce()
	out := make(map[int]RuleFact, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out, err
}
func loadRuleFacts() (map[int]RuleFact, error) {
	out := map[int]RuleFact{}
	files, err := fs.Glob(coreruleset.FS, "@owasp_crs/REQUEST-*.conf")
	if err != nil {
		return nil, err
	}
	files = append(files, "@coraza.conf-recommended")
	for _, file := range files {
		b, err := fs.ReadFile(coreruleset.FS, file)
		if err != nil {
			return nil, err
		}
		parseRuleFacts(out, string(b), path.Base(file))
	}
	// These directives override/add the body parser and field rules at runtime.
	parseRuleFacts(out, directives(1, 5, 1000), "plugin inspection directives")
	var anchors map[string]struct {
		SHA256  string      `json:"sha256"`
		Version string      `json:"version"`
		Lines   map[int]int `json:"lines"`
		Tested  []int       `json:"tested"`
	}
	if err := json.Unmarshal(sourceLines, &anchors); err != nil {
		return nil, err
	}
	for file, a := range anchors {
		b, err := fs.ReadFile(coreruleset.FS, "@owasp_crs/"+file)
		if err != nil {
			continue
		}
		if fmt.Sprintf("%x", sha256.Sum256(b)) != a.SHA256 {
			continue
		}
		for id, line := range a.Lines {
			f, ok := out[id]
			if ok && f.File == file && "v"+strings.TrimPrefix(f.Version, "OWASP_CRS/") == a.Version {
				f.SourceLine = line
				for _, tested := range a.Tested {
					if tested == id {
						f.HasTests = true
						break
					}
				}
				out[id] = f
			}
		}
	}
	if len(out) < 100 {
		return nil, fmt.Errorf("embedded rule facts missing")
	}
	return out, nil
}

var factID = regexp.MustCompile(`\bid:\s*([0-9]+)`)
var factAction = regexp.MustCompile(`\b(msg|severity|tag|ver):'((?:\\.|[^'\\])*)'`)

func parseRuleFacts(out map[int]RuleFact, source, file string) {
	lines := strings.Split(source, "\n")
	for i := 0; i < len(lines); i++ {
		start := i + 1
		text := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(text, "SecRule ") {
			continue
		}
		for strings.HasSuffix(text, "\\") && i+1 < len(lines) {
			i++
			text = strings.TrimSuffix(text, "\\") + " " + strings.TrimSpace(lines[i])
		}
		id := factID.FindStringSubmatch(text)
		if id == nil {
			continue
		}
		n, _ := strconv.Atoi(id[1])
		f := RuleFact{ID: n, File: file, Line: start, Targets: strings.Fields(text)[1]}
		for _, a := range factAction.FindAllStringSubmatch(text, -1) {
			value := strings.ReplaceAll(a[2], `\'`, "'")
			switch a[1] {
			case "msg":
				f.Message = value
			case "severity":
				f.Severity = value
			case "ver":
				f.Version = value
			case "tag":
				if strings.HasPrefix(value, "paranoia-level/") {
					f.Paranoia, _ = strconv.Atoi(strings.TrimPrefix(value, "paranoia-level/"))
				}
				if strings.HasPrefix(value, "attack-") {
					f.Family = strings.TrimPrefix(value, "attack-")
				}
				if strings.HasPrefix(value, "capec/") {
					parts := strings.Split(value, "/")
					f.CAPEC, _ = strconv.Atoi(parts[len(parts)-1])
				}
			}
		}
		if n >= 200000 && n < 201000 {
			f.Family = "body parser"
			f.Version = "Coraza / plugin"
		}
		out[n] = f
	}
}
