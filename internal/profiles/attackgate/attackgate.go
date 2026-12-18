// Package attackgate sends real attacks through every field a service profile
// takes rules away from, and reports each attack class that stops being
// detected there. The bundled profiles pass it in the test suite; a community
// catalogue line must pass it in the maintainer tool before it is signed and in
// the plugin before it is offered, counted together with every other line for
// the same field, so a series of small additions cannot blind a field step by
// step.
package attackgate

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/engine/coraza"
	"zoraxy-waf-plugin/internal/fieldscope"
	"zoraxy-waf-plugin/internal/pathscope"
	"zoraxy-waf-plugin/internal/profiles"
)

//go:embed attacks.json
var corpusJSON []byte

// Classes are the attack classes every field is tested with.
var Classes = []string{"command", "sqli", "xss", "traversal", "php", "rfi"}

// Finding is one attack class a field no longer detects.
type Finding struct {
	Method   string
	Path     string
	Argument string
	Class    string
	// Payload is the attack that got through; empty when the whole class
	// lost its detection (Lost) or the clean control was blocked.
	Payload string
	Lost    bool
	// Control: a harmless request was blocked, so the field cannot be judged.
	Control bool
	// Unreached: no attack sent to the field is detected even without any
	// exception, so the test does not reach it (community lines only).
	Unreached bool
	Rules     []int
}

func (f Finding) String() string {
	where := f.Method + " " + f.Path
	if f.Argument != "" {
		where += " " + f.Argument
	}
	switch {
	case f.Control:
		return where + ": a harmless request is blocked here, so the attack test cannot judge this field"
	case f.Unreached:
		return where + ": attacks sent to this field are not detected even without any exception, so the attack test cannot judge it"
	case f.Lost:
		return where + ": no " + ClassName(f.Class) + " attack of the test set is blocked any more"
	}
	return where + ": a " + ClassName(f.Class) + " attack is no longer blocked (" + strconv.Quote(f.Payload) + ")"
}

// ClassName is the plain-language name of an attack class.
func ClassName(class string) string {
	switch class {
	case "command":
		return "command injection"
	case "sqli":
		return "SQL injection"
	case "xss":
		return "cross-site scripting"
	case "traversal":
		return "path traversal"
	case "php":
		return "PHP injection"
	case "rfi":
		return "remote file inclusion"
	}
	return class
}

// Gate runs the attack test with one engine.
type Gate struct {
	eng    engine.Engine
	corpus map[string][]string
	// Blocking: a class targeted in a field still counts as detected only
	// when one of its attacks is still blocked there, not merely matched
	// below the blocking score (community lines).
	Blocking bool
	// community: the lines under test that the plugin does not ship. A blind
	// spot a shipped line declares never excuses what they take away.
	community map[string]bool
}

func lineKey(x profiles.Exception) string {
	// fmt prints maps sorted by key, so the blind spots compare as a set.
	return fmt.Sprint(x.Method, "\n", x.Path, "\n", x.Argument, "\n", x.Protocol, "\n", x.MediaType, "\n", x.Rules, "\n", x.TargetClass, "\n", x.AcceptedBlindSpot)
}

// concrete is a request path an exception path applies to: every placeholder
// becomes one literal segment (a terminal star matches it as a prefix). Only
// for checks that a pattern is not empty; requests use fill.
func concrete(path string) string { return fill(path, "x7") }

// fill turns every star of a path or field pattern into name.
func fill(pattern, name string) string { return strings.ReplaceAll(pattern, "*", name) }

// unused returns a name no line of p uses as a path segment or field name, so
// a star filled with it never meets a line by accident: a tested request has
// exactly the lines in force that real requests matching the pattern have.
func unused(p profiles.Profile) string {
	used := map[string]bool{}
	for _, x := range p.Exceptions {
		for _, s := range strings.Split(x.Path, "/") {
			used[s] = true
		}
		for _, s := range fieldToken.FindAllString(strings.ToLower(x.Argument), -1) {
			used[s] = true
		}
	}
	for i := 7; ; i++ {
		if name := "x" + strconv.Itoa(i); !used[name] {
			return name
		}
	}
}

// applies: x is in force for a request with this method and path, matched the
// way the plugin matches exception paths.
func applies(x profiles.Exception, method, path string) bool {
	return x.Method == method && pathscope.Match(x.Path, path)
}

// reaches: x takes rules away from field ("" = the whole request) of a request
// it applies to: a whole-request line reaches every field, a field line the
// fields its name or pattern matches the way the engine matches it.
func reaches(x profiles.Exception, field string) bool {
	return x.Argument == "" || field != "" && fieldscope.Matches(strings.ToLower(x.Argument), strings.ToLower(field))
}

// meetPath returns the path pattern of the addresses both patterns apply to,
// or false when no address does. Every star is a whole segment: an interior
// star is exactly one segment, a trailing star the rest of the path.
func meetPath(a, b string) (string, bool) {
	A, B := strings.Split(a, "/"), strings.Split(b, "/")
	var out []string
	for i := 0; ; i++ {
		if i == len(A) || i == len(B) {
			if len(A) != len(B) {
				return "", false
			}
			break
		}
		if i == len(A)-1 && A[i] == "*" {
			out = append(out, B[i:]...)
			break
		}
		if i == len(B)-1 && B[i] == "*" {
			out = append(out, A[i:]...)
			break
		}
		switch {
		case A[i] == "*":
			out = append(out, B[i])
		case B[i] == "*" || A[i] == B[i]:
			out = append(out, A[i])
		default:
			return "", false
		}
	}
	m := strings.Join(out, "/")
	return m, pathscope.Match(a, concrete(m)) && pathscope.Match(b, concrete(m))
}

var fieldToken = regexp.MustCompile(`[^.\[\]]+|[.\[\]]`)

// newTestEngine builds the engine of the community attack test: the CRS
// rules, plus the app's CRS exclusion package switched on for the host the
// test requests go to, the way the plugin runs it on a host with the profile.
var newTestEngine = func(pkg string) (engine.Engine, error) {
	if pkg == "" {
		return coraza.New([]int{1}, 5)
	}
	return coraza.NewWithPlugins([]int{1}, 5, map[string][]string{pkg: {testHost}})
}

// PathsMeet: some request path matches both path patterns.
func PathsMeet(a, b string) bool { _, ok := meetPath(a, b); return ok }

// FieldsMeet: some field name matches both field patterns. Like Coraza for
// exclusions, field names are compared in lower case.
func FieldsMeet(a, b string) bool { _, ok := meetField(a, b); return ok }

// meetField returns the field pattern of the fields both patterns match, or
// false. A star is one name between separators, as the engine matches it;
// names compare in lower case, as Coraza compares exclusion keys.
func meetField(a, b string) (string, bool) {
	a, b = strings.ToLower(a), strings.ToLower(b)
	A, B := fieldToken.FindAllString(a, -1), fieldToken.FindAllString(b, -1)
	if len(A) != len(B) {
		return "", false
	}
	out := make([]string, len(A))
	for i := range A {
		switch {
		case A[i] == "*":
			out[i] = B[i]
		case B[i] == "*" || A[i] == B[i]:
			out[i] = A[i]
		default:
			return "", false
		}
	}
	m := strings.Join(out, "")
	return m, fieldscope.Matches(a, concrete(m)) && fieldscope.Matches(b, concrete(m))
}

// MaxOverlaps bounds the patterns one line's overlaps produce, and
// MaxTestRequests the requests the test sends for one entry: each costs about
// a hundred engine runs, and plugin and maintainer tool must reach the same
// verdict within the plugin's time budget. More is refused, not tested in part.
// testHost is the host of every test request.
const testHost = "app.example"

const (
	MaxOverlaps     = 64
	MaxTestRequests = 128
)

// errOverlaps: a line overlaps more lines than the test can combine, or the
// entry needs more test requests than allowed.
type errOverlaps struct {
	line  profiles.Exception
	entry bool
}

func (e errOverlaps) Error() string {
	where := fmt.Sprintf("%s %s %s", e.line.Method, e.line.Path, e.line.Argument)
	if e.entry {
		return fmt.Sprintf("%s: the entry needs more than %d test requests to test every combination of its overlapping lines; narrow or split lines", where, MaxTestRequests)
	}
	return fmt.Sprintf("%s: this line overlaps too many other lines to test every combination (more than %d patterns); narrow its path or field", where, MaxOverlaps)
}

// meets is start and every pattern that arises from intersecting it with the
// others, any number of times: so each combination of lines that apply
// together somewhere has a pattern of exactly the places where they do.
func meets(start string, others []string, meet func(a, b string) (string, bool)) ([]string, bool) {
	out, seen := []string{start}, map[string]bool{start: true}
	for i := 0; i < len(out); i++ {
		for _, o := range others {
			m, ok := meet(out[i], o)
			if !ok || seen[m] {
				continue
			}
			if len(out) == MaxOverlaps {
				return nil, false
			}
			seen[m] = true
			out = append(out, m)
		}
	}
	return out, true
}

// point is one request the test sends: a method, a concrete address and a
// concrete field ("" = the whole request), and where a finding is reported.
// probe is the field a whole-request request carries the attack in: a name no
// line uses, so no field line reaches it.
type point struct{ method, addr, field, path, argument, probe string }

// points are the requests that test lines: for every line, one request for
// every combination of the profile's lines that apply together at an address
// the line applies to and reach a field it reaches (path and field patterns
// intersected with each other any number of times, a trailing star also one
// segment deeper; stars filled with a name no line uses). Requests in force
// with the same lines in the same way are sent once.
func points(p profiles.Profile, lines []profiles.Exception) ([]point, error) {
	seen := map[string]bool{}
	var out []point
	ph := unused(p)
	for _, c := range lines {
		var same []profiles.Exception
		var paths []string
		for _, x := range p.Exceptions {
			if x.Method == c.Method {
				same, paths = append(same, x), append(paths, x.Path)
			}
		}
		pats, ok := meets(c.Path, paths, meetPath)
		if !ok {
			return nil, errOverlaps{line: c}
		}
		for _, pat := range pats {
			addrs := []string{fill(pat, ph)}
			if strings.HasSuffix(pat, "/*") {
				addrs = append(addrs, fill(pat, ph)+"/"+ph)
			}
			for _, addr := range addrs {
				if !pathscope.Match(c.Path, addr) {
					continue
				}
				var here []int
				var fields []string
				for i, x := range same {
					if applies(x, c.Method, addr) {
						here = append(here, i)
						if x.Argument != "" {
							fields = append(fields, x.Argument)
						}
					}
				}
				var fpats []string
				if c.Argument == "" {
					// A whole-request line reaches every field the others name.
					fpats = []string{""}
					have := map[string]bool{"": true}
					for _, f := range fields {
						if have[f] {
							continue
						}
						more, ok := meets(f, fields, meetField)
						if !ok {
							return nil, errOverlaps{line: c}
						}
						for _, m := range more {
							if !have[m] {
								have[m] = true
								fpats = append(fpats, m)
							}
						}
					}
				} else if fpats, ok = meets(c.Argument, fields, meetField); !ok {
					return nil, errOverlaps{line: c}
				}
				for _, fp := range fpats {
					field := fill(fp, ph)
					key := fmt.Sprint(c.Method, "|", kind(field), "|", here, "|")
					for _, i := range here {
						if reaches(same[i], field) {
							key += fmt.Sprint(i, ",")
						}
					}
					if seen[key] {
						continue
					}
					seen[key] = true
					if len(out) == MaxTestRequests {
						return nil, errOverlaps{line: c, entry: true}
					}
					pt := point{c.Method, addr, field, addr, field, ph}
					if pat == c.Path && addr == fill(c.Path, ph) && fp == c.Argument {
						pt.path, pt.argument = c.Path, c.Argument
					}
					out = append(out, pt)
				}
			}
		}
	}
	return out, nil
}

// kind is how request sends a field: whole request, JSON body, or by name.
func kind(field string) string {
	switch {
	case field == "":
		return "whole"
	case strings.HasPrefix(strings.ToLower(field), "json."):
		return "json"
	}
	return "named"
}

// Total is what the lines in force at one tested request switch off in its
// field: the shipped lines' rules and the community lines' rules.
type Total struct {
	Method, Path, Argument string
	Shipped, Community     []int
}

// Totals lists, for every request the attack test sends for added, the rules
// switched off in that field (the same counting as the 16-rule cap).
func Totals(offered profiles.Profile, added []profiles.Exception) ([]Total, error) {
	community := map[string]bool{}
	for _, x := range added {
		community[lineKey(x)] = true
	}
	pts, err := points(offered, added)
	if err != nil {
		return nil, err
	}
	return totals(offered, community, pts), nil
}

func totals(offered profiles.Profile, community map[string]bool, pts []point) []Total {
	var out []Total
	for _, pt := range pts {
		t := Total{Method: pt.method, Path: pt.path, Argument: pt.argument, Shipped: []int{}, Community: []int{}}
		for _, x := range offered.Exceptions {
			if !applies(x, pt.method, pt.addr) || !reaches(x, pt.field) {
				continue
			}
			if community[lineKey(x)] {
				t.Community = append(t.Community, x.Rules...)
			} else {
				t.Shipped = append(t.Shipped, x.Rules...)
			}
		}
		t.Shipped, t.Community = slices.Compact(slices.Sorted(slices.Values(t.Shipped))), slices.Compact(slices.Sorted(slices.Values(t.Community)))
		out = append(out, t)
	}
	return out
}

// Corpus returns the embedded attack set (class → payloads).
func Corpus() (map[string][]string, error) {
	var corpus map[string][]string
	if err := json.Unmarshal(corpusJSON, &corpus); err != nil {
		return nil, err
	}
	count := 0
	for _, class := range Classes {
		if len(corpus[class]) < 5 {
			return nil, errors.New("attack set: each class needs at least 5 payloads")
		}
		count += len(corpus[class])
	}
	if count < 20 {
		return nil, errors.New("attack set needs at least 20 payloads")
	}
	return corpus, nil
}

// New uses eng, which must be a Coraza engine with the OWASP CRS at paranoia
// level 1 and the default anomaly threshold.
func New(eng engine.Engine) (*Gate, error) {
	corpus, err := Corpus()
	if err != nil {
		return nil, err
	}
	return &Gate{eng: eng, corpus: corpus}, nil
}

// Check tests every line of lines (nil: every line of p) at every request
// points lists, with every exception of p in force that the plugin applies to
// that request. A field a secret line covers is skipped: no rule inspects it by
// design (see profiles.ClassSecret).
func (g *Gate) Check(ctx context.Context, p profiles.Profile, lines []profiles.Exception) ([]Finding, error) {
	if lines == nil {
		lines = p.Exceptions
	}
	pts, err := points(p, lines)
	if err != nil {
		return nil, err
	}
	return g.check(ctx, p, pts)
}

func (g *Gate) check(ctx context.Context, p profiles.Profile, pts []point) ([]Finding, error) {
	extra, err := p.ExtraMethods()
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, pt := range pts {
		found, err := g.checkPoint(ctx, p, pt, slices.Contains(extra, pt.method))
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	return out, nil
}

func (g *Gate) checkPoint(ctx context.Context, p profiles.Profile, pt point, extraMethod bool) ([]Finding, error) {
	opts := engine.Options{ParanoiaLevel: 1}
	// The profile's methods are allowed on the host the way the service
	// allows them: by removing the method rule for this transaction.
	var methodRule []engine.Exclusion
	if extraMethod {
		methodRule = []engine.Exclusion{{RuleID: 911100}}
		opts.Exclusions = append(opts.Exclusions, methodRule...)
	}
	// The same request without the community lines (community mode only).
	shipped := engine.Options{ParanoiaLevel: 1, Exclusions: slices.Clone(methodRule)}
	ex := profiles.Exception{Method: pt.method, Path: pt.addr, Argument: pt.field}
	// Classes deliberately targeted in this field by any line of the profile.
	targeted := map[string]bool{}
	blind := map[string]string{}
	for _, x := range p.Exceptions {
		if !applies(x, pt.method, pt.addr) {
			continue
		}
		for _, id := range x.Rules {
			opts.Exclusions = append(opts.Exclusions, engine.Exclusion{RuleID: id, Argument: x.Argument})
			if !g.community[lineKey(x)] {
				shipped.Exclusions = append(shipped.Exclusions, engine.Exclusion{RuleID: id, Argument: x.Argument})
			}
		}
		if reaches(x, pt.field) {
			if x.TargetClass == profiles.ClassSecret {
				return nil, nil
			}
			targeted[x.TargetClass] = true
			for c, r := range x.AcceptedBlindSpot {
				blind[c] = r
			}
		}
	}
	where := Finding{Method: pt.method, Path: pt.path, Argument: pt.argument}
	// A clean request proves unrelated protocol rules do not mask a loss.
	clean, err := g.eng.Inspect(ctx, request(ex, "A normal note", pt.probe), opts)
	if err != nil {
		return nil, err
	}
	if clean.Interrupted {
		f := where
		f.Control, f.Rules = true, ruleIDs(clean)
		return []Finding{f}, nil
	}
	baseOpts := engine.Options{ParanoiaLevel: 1, Exclusions: methodRule}
	var out []Finding
	reached := false
	for _, class := range Classes {
		family := profiles.ClassFamilies[class]
		seen, still, stillShipped := false, false, false
		targetedHere := targeted[class]
		for _, payload := range g.corpus[class] {
			req := request(ex, payload, pt.probe)
			base, err := g.eng.Inspect(ctx, req, baseOpts)
			if err != nil {
				return nil, err
			}
			d, err := g.eng.Inspect(ctx, request(ex, payload, pt.probe), opts)
			if err != nil {
				return nil, err
			}
			// Only detection the rule set had without the profile can be lost.
			detected := base.Interrupted && inFamily(base, family)
			seen = seen || detected
			if inFamily(d, family) && (!g.Blocking || !targetedHere || d.Interrupted) {
				still = true
			}
			lost := detected && (!d.Interrupted || !inFamily(d, family))
			// A blind spot of a shipped line excuses only what the shipped
			// lines lose themselves, never what community lines add to it.
			shippedBlocks := false
			if g.Blocking && blind[class] != "" && detected && (!stillShipped || lost && !targetedHere) {
				s, err := g.eng.Inspect(ctx, request(ex, payload, pt.probe), shipped)
				if err != nil {
					return nil, err
				}
				shippedBlocks = s.Interrupted && inFamily(s, family)
				stillShipped = stillShipped || shippedBlocks
			}
			if lost && !targetedHere && (blind[class] == "" || shippedBlocks) {
				f := where
				f.Class, f.Payload, f.Rules = class, payload, ruleIDs(d)
				out = append(out, f)
			}
		}
		reached = reached || seen
		if seen && !still && (blind[class] == "" || stillShipped) {
			f := where
			f.Class, f.Lost = class, true
			out = append(out, f)
		}
	}
	if g.Blocking && !reached {
		f := where
		f.Unreached = true
		out = append(out, f)
	}
	return out, nil
}

// request builds the request an app client sends to this field: a JSON body
// for a JSON field, a form body or query parameter for any other named field,
// and for a whole-request protocol line a bodyless request with the attack in
// the query field probe and the header the app sends.
func request(ex profiles.Exception, value, probe string) *engine.Request {
	r := &engine.Request{ID: "gate", Method: ex.Method, Proto: "HTTP/1.1", Host: testHost, ClientIP: "203.0.113.7", Header: map[string][]string{
		"User-Agent":      {"Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"},
		"Accept":          {"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
		"Accept-Language": {"en-US,en;q=0.5"},
		"Accept-Encoding": {"gzip, deflate"},
	}}
	path := concrete(ex.Path)
	body := func(b []byte, contentType string) {
		r.Header["Content-Type"] = []string{contentType}
		r.Header["Content-Length"] = []string{strconv.Itoa(len(b))}
		r.Body = b
	}
	switch {
	case ex.Argument == "":
		r.RawURI = path + "?" + url.QueryEscape(probe) + "=" + url.QueryEscape(value)
		r.Header["Content-Type"] = []string{"text/plain; charset=utf-8"}
	case strings.HasPrefix(strings.ToLower(ex.Argument), "json."):
		b, _ := json.Marshal(map[string]string{ex.Argument[len("json."):]: value})
		r.RawURI = path
		body(b, "application/json")
	case ex.Method == "GET" || ex.Method == "HEAD" || ex.Method == "OPTIONS":
		r.RawURI = path + "?" + url.QueryEscape(ex.Argument) + "=" + url.QueryEscape(value)
	default:
		r.RawURI = path
		body([]byte(url.QueryEscape(ex.Argument)+"="+url.QueryEscape(value)), "application/x-www-form-urlencoded")
	}
	return r
}

func inFamily(d engine.Decision, family [2]int) bool {
	return slices.ContainsFunc(d.Matches, func(m engine.Match) bool { return m.RuleID >= family[0] && m.RuleID <= family[1] })
}

func ruleIDs(d engine.Decision) []int {
	var ids []int
	for _, m := range d.Matches {
		ids = append(ids, m.RuleID)
	}
	return ids
}

// ErrRefused carries the findings of a refused community profile.
type ErrRefused struct{ Findings []string }

func (e ErrRefused) Error() string {
	return "refused by the attack test: " + strings.Join(e.Findings, "; ")
}

// MaxCommunityRulesPerField: across all versions, community lines may switch
// off at most this many rules in one field (the size of one proposal).
const MaxCommunityRulesPerField = 16

// CheckCommunity tests a catalogue offer (the profile the plugin would apply)
// with its community lines. A community line may not take a field out of every
// rule or declare a blind spot: those need the code review of a bundled profile.
// It builds its own engine (paranoia level 1, threshold 5), so the verdict does
// not depend on how an installation configured its own engine.
func CheckCommunity(ctx context.Context, offered profiles.Profile, added []profiles.Exception) error {
	var refused []string
	community := map[string]bool{}
	for _, ex := range added {
		if !slices.ContainsFunc(offered.Exceptions, func(x profiles.Exception) bool { return lineKey(x) == lineKey(ex) }) {
			return errors.New("attack test: a community line is not part of the offer it is tested with")
		}
		community[lineKey(ex)] = true
		if ex.TargetClass == profiles.ClassSecret {
			refused = append(refused, ex.Method+" "+ex.Path+" "+ex.Argument+": a community line cannot take a field out of every rule")
		}
		if len(ex.AcceptedBlindSpot) > 0 {
			refused = append(refused, ex.Method+" "+ex.Path+" "+ex.Argument+": a community line cannot declare a blind spot")
		}
	}
	// The cap counts every community line in force at each request the test
	// sends: overlapping path patterns, field patterns and whole-request lines.
	pts, err := points(offered, added)
	var overlaps errOverlaps
	if errors.As(err, &overlaps) {
		return ErrRefused{append(refused, err.Error())}
	} else if err != nil {
		return err
	}
	for _, t := range totals(offered, community, pts) {
		if len(t.Community) > MaxCommunityRulesPerField {
			refused = append(refused, fmt.Sprintf("%s %s %s: community lines switch off %d rules in this field, at most %d are allowed", t.Method, t.Path, t.Argument, len(t.Community), MaxCommunityRulesPerField))
		}
	}
	if len(refused) > 0 {
		slices.Sort(refused)
		return ErrRefused{refused}
	}
	if len(added) == 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	eng, err := newTestEngine(offered.CRSPlugin)
	if err != nil {
		return fmt.Errorf("attack test engine: %w", err)
	}
	defer eng.Close()
	g, err := New(eng)
	if err != nil {
		return err
	}
	g.Blocking, g.community = true, community
	found, err := g.check(ctx, offered, pts)
	if err != nil {
		return fmt.Errorf("attack test: %w", err)
	}
	for _, f := range found {
		refused = append(refused, f.String())
	}
	if len(refused) > 0 {
		return ErrRefused{refused}
	}
	return nil
}
