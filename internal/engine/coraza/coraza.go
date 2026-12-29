// Package coraza runs OWASP CRS v4 in-process with Coraza v3.
//
// One WAF is compiled per (paranoia level, field limit) pair, once per configuration
// snapshot; requests never trigger rule compilation. Only request phases
// (1 and 2) and logging (5) are executed.
package coraza

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	corazawaf "github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/crsplugins"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/fieldscope"
)

// CRSVersion is the rule set embedded by the pinned coraza-coreruleset module.
const CRSVersion = "OWASP_CRS/4.25.0"

// MaxBody is the largest body the engine accepts. Zoraxy sends at most
// 128 KiB (config.MaxBodyKBLimit); older cores sent up to 1 MiB.
const MaxBody = 1 << 20

// Rules that only report body-parser failures. When the core sent a
// truncated prefix, the failure is an artefact of truncation, not of the
// client, so these are excluded for that transaction (coverage is partial).
var truncationArtefactRules = []int{200002, 200003}

type Engine struct {
	wafs      map[config.FieldConfiguration]corazawaf.WAF
	rules     map[config.FieldConfiguration]int
	threshold int
	version   string
	ruleIDs   []int // request rule ids; read-only after New
}

func directives(pl, threshold, limit int) string {
	// The field limit and its two rules are Coraza's own (coraza.conf-recommended
	// of Coraza itself); the copy embedded in the CRS package lacks them. The
	// body rule also covers Coraza's memory budget for flattened JSON: since
	// Coraza 3.8.1 an overrun is a body error (rule 200002) instead of the
	// limit flag, and rule 200002 is dropped for a body Zoraxy cut, so without
	// this a cut JSON body over the budget would pass with its rest unseen.
	return fmt.Sprintf(`Include @coraza.conf-recommended
SecRuleRemoveById 200002
SecArgumentsLimit %[4]d
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:%[5]d,phase:1,t:none,log,deny,status:400,msg:'Field limit reached in the URL (%[4]d fields): the fields behind it are not inspected'"
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit %[3]d
SecRequestBodyInMemoryLimit %[3]d
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecAuditEngine Off
Include @crs-setup.conf.example
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%[1]d"
SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%[2]d,setvar:tx.outbound_anomaly_score_threshold=4"
Include @owasp_crs/REQUEST-*.conf
# Evaluate detectable attacks before refusing a body for its unseen rest.
# Reuse 200002 so existing scoped exceptions still apply.
SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.',logdata:'%%{reqbody_error_msg}',severity:2"
SecRule ARGUMENTS_LIMIT_REACHED|REQBODY_ERROR_MSG "@rx ^1$|byte budget" "id:%[6]d,phase:2,t:none,log,deny,status:400,msg:'Body has more fields than the WAF reads (%[4]d, or the memory budget for JSON): the fields behind the limit are not inspected'"
`, pl, threshold, MaxBody, limit, config.FieldLimitRuleURL, config.FieldLimitRuleBody)
}

// New compiles one WAF per requested paranoia level (1-4).
func New(levels []int, threshold int) (*Engine, error) { return NewWithPlugins(levels, threshold, nil) }

// requestRuleIDs lists every rule id of the embedded CRS request rules
// (REQUEST-9*.conf). An AllRules exclusion removes its field from each of
// them: the same effect as CRS' own advice for secret fields,
// SecRuleUpdateTargetByTag "OWASP_CRS" "!ARGS:<field>", but per request.
var requestRuleIDs = sync.OnceValues(func() ([]int, error) {
	idRx := regexp.MustCompile(`\bid\s*:\s*['"]?(\d+)`)
	argsRx := regexp.MustCompile(`(^|[|!&])ARGS(_GET|_POST)?(_NAMES)?($|[|:])`)
	seen := map[int]bool{}
	var ids []int
	// Same files as the Include in directives(), so the two cannot drift.
	files, err := fs.Glob(coreruleset.FS, "@owasp_crs/REQUEST-*.conf")
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		b, err := fs.ReadFile(coreruleset.FS, f)
		if err != nil {
			return nil, err
		}
		// One directive per logical line (continuations joined). A chain
		// child has no id: it belongs to the rule before it, and Coraza
		// applies a target removal of the parent to its chain (ParentID_).
		current := 0
		for _, l := range strings.Split(strings.ReplaceAll(string(b), "\\\n", " "), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			if m := idRx.FindStringSubmatch(l); m != nil {
				current, _ = strconv.Atoi(m[1])
			}
			fields := strings.Fields(l)
			if len(fields) < 2 || fields[0] != "SecRule" || current == 0 || seen[current] {
				continue
			}
			if argsRx.MatchString(fields[1]) {
				seen[current] = true
				ids = append(ids, current)
			}
		}
	}
	if len(ids) < 100 {
		return nil, fmt.Errorf("embedded CRS request rules not found")
	}
	sort.Ints(ids)
	return ids, nil
})

// argVariables: every collection a field reaches CRS through; a rule may
// read the query or the body arguments alone (921150 reads ARGS_GET).
var argVariables = []variables.RuleVariable{variables.Args, variables.ArgsNames, variables.ArgsGet, variables.ArgsGetNames, variables.ArgsPost, variables.ArgsPostNames}

// NewWithPlugins is the compatibility adapter: 1000 fields, block on overflow.
// Service snapshots use NewWithConfigurations and always pass an explicit mode.
func NewWithPlugins(levels []int, threshold int, hosts map[string][]string) (*Engine, error) {
	variants := make([]config.FieldConfiguration, 0, len(levels))
	for _, pl := range levels {
		variants = append(variants, config.FieldConfiguration{ParanoiaLevel: pl, MaxFields: config.FieldLimit})
	}
	return NewWithConfigurations(variants, threshold, hosts)
}

// NewWithConfigurations compiles each distinct referenced pair exactly once.
func NewWithConfigurations(variants []config.FieldConfiguration, threshold int, hosts map[string][]string) (*Engine, error) {
	before, after, err := crsplugins.Directives(hosts)
	if err != nil {
		return nil, err
	}
	unique := map[config.FieldConfiguration]bool{}
	for _, v := range variants {
		if v.ParanoiaLevel < 1 || v.ParanoiaLevel > 4 || v.MaxFields < 1 || v.MaxFields > config.MaxFieldsLimit {
			return nil, fmt.Errorf("invalid field configuration")
		}
		unique[v] = true
	}
	if len(unique) == 0 || len(unique) > config.MaxFieldConfigurations {
		return nil, fmt.Errorf("field configurations must number 1-%d", config.MaxFieldConfigurations)
	}
	if threshold < 1 {
		return nil, fmt.Errorf("invalid anomaly threshold %d", threshold)
	}
	ids, err := requestRuleIDs()
	if err != nil {
		return nil, err
	}
	e := &Engine{wafs: map[config.FieldConfiguration]corazawaf.WAF{}, rules: map[config.FieldConfiguration]int{}, threshold: threshold, version: corazaVersion(), ruleIDs: ids}
	for _, v := range variants {
		if _, ok := e.wafs[v]; ok {
			continue
		}
		waf, err := corazawaf.NewWAF(corazawaf.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(strings.Replace(directives(v.ParanoiaLevel, threshold, v.MaxFields), "Include @owasp_crs/REQUEST-*.conf", before+"Include @owasp_crs/REQUEST-*.conf\n"+after, 1)))
		if err != nil {
			e.Close()
			return nil, fmt.Errorf("compile CRS PL%d, fields %d: %w", v.ParanoiaLevel, v.MaxFields, err)
		}
		e.wafs[v] = waf
		if wr, ok := waf.(experimental.WAFWithRules); ok {
			e.rules[v] = wr.RulesCount()
		}
	}
	// Exclusions depend on transaction methods that are not part of the
	// stable Coraza interface; verify once at compile time, not per request.
	for _, waf := range e.wafs {
		tx := waf.NewTransaction()
		_, ok1 := tx.(ruleRemover)
		_, ok2 := tx.(targetRemover)
		vs, ok3 := tx.(variableState)
		ok4 := false
		if ok3 {
			_, ok4 = vs.Variables().ArgumentsLimitReached().(interface{ Set(string) })
			_, processorOK := vs.Variables().RequestBodyProcessor().(interface{ Set(string) })
			ok4 = ok4 && processorOK
		}
		tx.Close()
		if !ok1 || !ok2 {
			e.Close()
			return nil, fmt.Errorf("coraza transaction does not support per-transaction rule removal")
		}
		if !ok3 || !ok4 {
			e.Close()
			return nil, fmt.Errorf("coraza transaction does not expose mutable transaction-local field limit state")
		}
		break
	}
	return e, nil
}

func corazaVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/corazawaf/coraza/v3" {
				return d.Version
			}
		}
	}
	return "v3"
}

type ruleRemover interface{ RemoveRuleByID(id int) }

// variableState reads the transaction's variables (not part of the stable
// Coraza interface; verified once in New).
type variableState interface {
	Variables() plugintypes.TransactionVariables
}

// fieldLimitReached reports whether Coraza dropped fields behind the limit.
func fieldLimitReached(tx types.Transaction) bool {
	vs, ok := tx.(variableState)
	return ok && vs.Variables().ArgumentsLimitReached().Get() == "1"
}

type targetRemover interface {
	RemoveRuleTargetByID(id int, variable variables.RuleVariable, key string, keyRx *regexp.Regexp)
}

func (e *Engine) Capabilities() engine.Capabilities {
	return engine.Capabilities{Name: "coraza", RequestBody: true, RuleExclusions: true, ParanoiaLevels: true, RuleDetails: true, FieldPolicy: true}
}

func (e *Engine) Health() engine.Health {
	variants := make([]config.FieldConfiguration, 0, len(e.wafs))
	total := 0
	for v := range e.wafs {
		variants = append(variants, v)
		if e.rules[v] > total {
			total = e.rules[v]
		}
	}
	sort.Slice(variants, func(i, j int) bool {
		if variants[i].ParanoiaLevel != variants[j].ParanoiaLevel {
			return variants[i].ParanoiaLevel < variants[j].ParanoiaLevel
		}
		return variants[i].MaxFields < variants[j].MaxFields
	})
	return engine.Health{
		OK:      len(e.wafs) > 0,
		Detail:  fmt.Sprintf("Coraza %s, compiled (PL, fields) %v, anomaly threshold %d, request phases only", e.version, variants, e.threshold),
		RuleSet: CRSVersion,
		Rules:   total,
	}
}

func (e *Engine) Close() error {
	for pl, w := range e.wafs {
		if c, ok := w.(experimental.WAFCloser); ok {
			c.Close()
		}
		delete(e.wafs, pl)
	}
	return nil
}

// Inspect evaluates request phases synchronously. ctx is checked at entry
// and between processing steps; a running rule phase is not interruptible,
// so the caller bounds concurrency and request/body size.
func (e *Engine) Inspect(ctx context.Context, r *engine.Request, o engine.Options) (d engine.Decision, err error) {
	if o.MaxFields == 0 {
		o.MaxFields = config.FieldLimit
	}
	defer func() {
		// Time may run out before the body is measured. One that cannot be
		// checked to the end is refused for that, not passed on as a failed check.
		if errors.Is(err, context.DeadlineExceeded) && readAsJSON(r, o) {
			if limit := jsonLimit(r.Body, o.MaxFields, jsonBudget(len(r.Body), o.MaxFields)); limit != "" {
				d.InspectionLimit, err = limit, engine.ErrResourceLimit
			}
		}
	}()
	if err := ctx.Err(); err != nil {
		return d, err
	}
	if o.URLMaxFields == 0 {
		o.URLMaxFields = o.MaxFields
	}
	if o.URLMaxFields != o.MaxFields {
		return d, fmt.Errorf("%w: Coraza requires equal effective URL/body field limits", engine.ErrUnsupported)
	}
	if o.URLFieldOverflow != "" && o.URLFieldOverflow != config.URLFieldOverflowBlock && o.URLFieldOverflow != config.URLFieldOverflowPrefix {
		return d, fmt.Errorf("unsupported URL field overflow policy")
	}
	if o.FieldOverflow != "" && o.FieldOverflow != config.FieldOverflowBlock && o.FieldOverflow != config.FieldOverflowPrefix {
		return d, fmt.Errorf("unsupported field overflow policy")
	}
	waf, ok := e.wafs[config.FieldConfiguration{ParanoiaLevel: o.ParanoiaLevel, MaxFields: o.MaxFields}]
	if !ok {
		return d, fmt.Errorf("paranoia level %d with field limit %d is not compiled in this snapshot", o.ParanoiaLevel, o.MaxFields)
	}
	if len(r.Body) > MaxBody {
		return d, fmt.Errorf("body prefix exceeds %d bytes", MaxBody)
	}
	var tx types.Transaction
	if r.ID != "" {
		tx = waf.NewTransactionWithID(r.ID)
	} else {
		tx = waf.NewTransaction()
	}
	urlLimit, limit := false, "" // limit: what ends the check of a JSON body early
	defer func() {
		// Coverage survives deadline/error exits and clearing the shared native
		// flag between URL/body phases; argument collections are never modified.
		d.FieldLimit = d.FieldLimit || urlLimit || fieldLimitReached(tx)
		if d.InspectionLimit == "" {
			d.InspectionLimit = resourceLimit(tx, limit)
		}
		// Logging phase and cleanup run on every exit path.
		tx.ProcessLogging()
		tx.Close()
	}()

	rr, tr := tx.(ruleRemover), tx.(targetRemover)
	if o.URLFieldOverflow == config.URLFieldOverflowPrefix || o.URLFieldOverflow == "" && o.FieldOverflow == config.FieldOverflowPrefix {
		rr.RemoveRuleByID(config.FieldLimitRuleURL)
	}
	if o.FieldOverflow == config.FieldOverflowPrefix {
		rr.RemoveRuleByID(config.FieldLimitRuleBody)
	}
	processor := ""
	for _, x := range o.Exclusions {
		if x.Protocol != "" || x.MediaType != "" {
			allowed, p := protocolVariant(r, x)
			if !allowed {
				continue
			}
			if p != "" {
				processor = p
			}
		}
		if x.AllRules {
			if x.Argument == "" {
				continue // never a whole request
			}
			for _, id := range e.ruleIDs {
				for _, v := range argVariables {
					tr.RemoveRuleTargetByID(id, v, x.Argument, nil)
				}
			}
			continue
		}
		if x.Argument == "" {
			rr.RemoveRuleByID(x.RuleID)
			if x.RuleID == config.FieldLimitRuleURL {
				// One flag, two rules (URL in phase 1, body in phase 2): a
				// limit reached in the URL also trips the body rule, so an
				// exception for the URL rule has to lift both. An exception
				// for the body rule leaves the limit of the URL in place.
				rr.RemoveRuleByID(config.FieldLimitRuleBody)
			}
			continue
		}
		for _, v := range argVariables {
			// Coraza matches a key pattern against the lower-cased field
			// name (and compares literal keys in lower case), so the pattern
			// is lower-cased too: "json.*.Title" lifts the rule from Title.
			// Whether it is a valid pattern is decided as saved.
			var rx *regexp.Regexp
			if strings.Contains(x.Argument, "*") && fieldscope.Canonical(x.Argument) {
				rx = fieldscope.KeyRegex(strings.ToLower(x.Argument))
			}
			if rx != nil {
				tr.RemoveRuleTargetByID(x.RuleID, v, "", rx)
			} else {
				tr.RemoveRuleTargetByID(x.RuleID, v, x.Argument, nil)
			}
		}
	}
	if r.BodyTruncated {
		for _, id := range truncationArtefactRules {
			rr.RemoveRuleByID(id)
		}
	}

	tx.ProcessConnection(r.ClientIP, 0, "", 0)
	proto := r.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	tx.ProcessURI(r.RawURI, r.Method, proto)
	tx.SetServerName(config.CanonicalHost(r.Host))
	if host := cmp.Or(r.HostHeader, r.Host); host != "" {
		tx.AddRequestHeader("Host", host)
	}
	keys := make([]string, 0, len(r.Header))
	for k := range r.Header {
		if !strings.EqualFold(k, "Host") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for i, k := range keys {
		if i%32 == 31 {
			if err := ctx.Err(); err != nil {
				return d, err
			}
		}
		for _, v := range r.Header[k] {
			tx.AddRequestHeader(k, v)
		}
	}
	if err := ctx.Err(); err != nil {
		return d, err
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return e.finish(tx, it, limit)
	}
	if processor != "" {
		// Phase-one defaults may select a parser, so force the reviewed processor
		// afterwards, before any body bytes are parsed. Body access stays enabled.
		tx.(variableState).Variables().RequestBodyProcessor().(interface{ Set(string) }).Set(processor)
	}
	if o.URLFieldOverflow != "" {
		// Coraza shares this flag across URL and body. A prefix-only URL
		// approval must not reject an in-budget body in phase 2, or lift an
		// independently overflowing body. Keep the partial evidence separately.
		urlLimit = fieldLimitReached(tx)
		tx.(variableState).Variables().ArgumentsLimitReached().(interface{ Set(string) }).Set("0")
	}
	if err := ctx.Err(); err != nil {
		return d, err
	}
	if len(r.Body) > 0 {
		var it *types.Interruption
		var err error
		if strings.EqualFold(tx.(variableState).Variables().RequestBodyProcessor().Get(), "json") {
			it, limit, err = writeJSON(tx, r.Body, o.MaxFields)
		} else {
			it, _, err = tx.WriteRequestBody(r.Body)
		}
		if err != nil {
			return d, fmt.Errorf("write body: %w", err)
		} else if it != nil {
			return e.finish(tx, it, limit)
		}
	}
	if err := ctx.Err(); err != nil {
		if limit != "" { // known already: not for lack of time
			return e.finish(tx, nil, limit)
		}
		return d, err
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		return d, fmt.Errorf("process body: %w", err)
	}
	return e.finish(tx, it, limit)
}

var scoreRx = regexp.MustCompile(`Total Score: (\d+)`)

func (e *Engine) decide(tx types.Transaction, it *types.Interruption) engine.Decision {
	d := engine.Decision{RuleDetails: true, FieldLimit: fieldLimitReached(tx)}
	if it != nil {
		d.Interrupted = true
		d.Action = it.Action
		d.Status = it.Status
		if d.Status < 400 || d.Status > 599 {
			d.Status = 403
		}
	}
	for _, mr := range tx.MatchedRules() {
		meta := mr.Rule()
		msg := mr.Message()
		if l, ok := mr.(interface{ Log() bool }); (ok && !l.Log()) || msg == "" {
			continue // nolog bookkeeping rules
		}
		m := engine.Match{RuleID: meta.ID(), Message: engine.Printable(msg), Severity: meta.Severity().String(), Phase: int(meta.Phase()), Tags: meta.Tags()}
		seen := map[string]bool{}
		for _, md := range mr.MatchedDatas() {
			// MatchData.Value is the transformed operator input. Reduce it here;
			// never retain the value, logdata, a substring, or its length.
			spaces := strings.ContainsAny(md.Value(), " 	\r\n")
			if m.ValueSpaces == nil {
				m.ValueSpaces = new(bool)
				*m.ValueSpaces = spaces
			} else {
				*m.ValueSpaces = *m.ValueSpaces && spaces
			}
			t := md.Variable().Name()
			if k := md.Key(); k != "" {
				if len(k) > 128 {
					k = k[:128]
				}
				t += ":" + engine.Printable(k)
			}
			if !seen[t] && len(m.Targets) < 16 {
				seen[t] = true
				m.Targets = append(m.Targets, t)
			}
		}
		if meta.ID() == 949110 {
			if s := scoreRx.FindStringSubmatch(msg); s != nil {
				d.AnomalyScore, _ = strconv.Atoi(s[1])
			}
		}
		d.Matches = append(d.Matches, m)
	}
	return d
}
