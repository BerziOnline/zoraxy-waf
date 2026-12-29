// Package engine defines the adapter contract between the plugin runtime and
// an inspection engine (in-process Coraza, remote CrowdSec AppSec, ...).
package engine

import (
	"context"
	"errors"
	"strings"
)

// Request is one HTTP request as seen by Zoraxy before routing.
type Request struct {
	ID            string
	Method        string
	RawURI        string
	Proto         string
	Host          string // the name Zoraxy routes by
	HostHeader    string // the Host header as it was sent, for the rules; empty: Host
	RouteID       string
	ClientIP      string
	Header        map[string][]string
	Body          []byte
	BodyTruncated bool
}

// Exclusion removes one rule, or one rule for one argument, from a single
// transaction before evaluation.
type Exclusion struct {
	Protocol  string
	MediaType string
	RuleID    int
	Argument  string // empty: remove the whole rule
	// AllRules removes Argument from every rule of the rule set (RuleID unused).
	AllRules bool
}

type Options struct {
	ParanoiaLevel    int
	MaxFields        int    // zero: compatibility default
	URLMaxFields     int    // zero inherits MaxFields; Coraza rejects unequal counts
	URLFieldOverflow string // block|prefix; empty retains legacy joint field action
	FieldOverflow    string // empty: legacy adapter block_notify; service always supplies policy
	Exclusions       []Exclusion
}

// Match is a redaction-safe description of a matched rule: no matched values.
type Match struct {
	RuleID   int      `json:"rule_id"`
	Message  string   `json:"message"`
	Severity string   `json:"severity,omitempty"`
	Phase    int      `json:"phase,omitempty"`
	Targets  []string `json:"targets,omitempty"` // e.g. ARGS_GET:q
	Tags     []string `json:"tags,omitempty"`
	// ValueSpaces describes Coraza's transformed matched value, never its
	// contents or length. Nil means unknown. For multi-value matches, true
	// means ALL matched values contain whitespace; a bare value wins.
	ValueSpaces *bool `json:"value_spaces,omitempty"`
}

// Decision is the engine's evaluation. Interrupted means the engine would
// block; the runtime decides whether to enforce it based on the mode.
type Decision struct {
	Interrupted  bool
	Status       int
	Action       string // engine action, e.g. deny / ban
	Matches      []Match
	AnomalyScore int
	// RuleDetails is false when the engine cannot report which rules
	// matched (CrowdSec AppSec response protocol).
	RuleDetails bool
	// FieldLimit: the request has more fields than the engine reads; the
	// fields behind the limit were not inspected. Set whether or not the
	// limit rules rejected the request (an exception can lift them).
	FieldLimit bool
	// InspectionLimit is a safe reason token for resource exhaustion, even
	// when limit/parser exceptions suppress the rule. Never parser text.
	InspectionLimit string
}

type Capabilities struct {
	Name           string `json:"name"`
	RequestBody    bool   `json:"request_body"`
	RuleExclusions bool   `json:"rule_exclusions"`
	ParanoiaLevels bool   `json:"paranoia_levels"`
	RuleDetails    bool   `json:"rule_details"`
	Challenge      bool   `json:"challenge"`
	ResponsePhases bool   `json:"response_phases"`
	FieldPolicy    bool   `json:"field_policy"`
	FullInspection bool   `json:"full_inspection"` // false: no complete capture / hard resource isolation
}

type Health struct {
	OK      bool   `json:"ok"`
	Detail  string `json:"detail"`
	RuleSet string `json:"rule_set,omitempty"`
	Rules   int    `json:"rules,omitempty"`
}

// Engine implementations must be safe for concurrent use. Inspect runs
// synchronously in the caller's goroutine and must check ctx at entry and
// between processing steps; it must not start background work that outlives
// the call.
type Engine interface {
	Capabilities() Capabilities
	Inspect(ctx context.Context, req *Request, opts Options) (Decision, error)
	Health() Health
	Close() error
}

var (
	// ErrResourceLimit: the body has a rest that cannot be checked. The cause
	// is the request, so this is no inspection failure.
	ErrResourceLimit = errors.New("inspection resource budget exhausted")
	ErrUnsupported   = errors.New("unsupported by engine")
	ErrChallenge     = errors.New("engine requested a challenge, which is not supported")
)

// Printable replaces control characters (line breaks included) in a name
// taken from a request, so it cannot start a new line in an alert or a log.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '·'
		}
		return r
	}, s)
}
