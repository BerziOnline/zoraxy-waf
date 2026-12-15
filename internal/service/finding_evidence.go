package service

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/engine/coraza"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/fieldscope"
	"zoraxy-waf-plugin/internal/learning"
)

// Counts are derived from redacted retained events, never new request capture.
type FindingEvidence struct {
	Since                  time.Time `json:"since"`
	Until                  time.Time `json:"until"`
	FirstSeen              time.Time `json:"first_seen,omitzero"`
	LastSeen               time.Time `json:"last_seen,omitzero"`
	ProtocolOnly           bool      `json:"protocol_only"`
	Samples                int       `json:"samples"`
	Days                   int       `json:"days"`
	Clients                int       `json:"clients"`
	LocalClients           int       `json:"local_clients"`
	LocalSamples           int       `json:"local_samples"`
	LoginSamples           int       `json:"login_samples"`
	InternetNoLoginSamples int       `json:"internet_no_login_samples"`
	ScoredSamples          int       `json:"scored_samples"`
	MaxScore               int       `json:"max_score"`
	FactsAvailable         bool      `json:"facts_available"`
	UnknownFamily          bool      `json:"unknown_family"`
	MultiFamily            bool      `json:"multi_family"`
	OutsideMultiFamily     bool      `json:"outside_multi_family"`
	UnknownMultiFamily     bool      `json:"unknown_multi_family"`
	NameOnly               bool      `json:"name_only"`
	PlainNames             bool      `json:"plain_names"`
	Locations              []string  `json:"locations"`
	Families               []string  `json:"families"`
	PrivateAddresses       []string  `json:"private_addresses"`
	UserAgents             []string  `json:"user_agents"`
	ContentTypes           []string  `json:"content_types"`
	UserAgentsMore         int       `json:"user_agents_more"`
	ContentTypesMore       int       `json:"content_types_more"`
	AppSamples             int       `json:"app_samples"`
	AttackSamples          int       `json:"attack_samples"`
	// RFIValueSpaces is true only if every stored request has exclusively
	// whitespace-containing 931120 match values; false wins over unknown.
	RFIValueSpaces *bool `json:"rfi_value_spaces,omitempty"`
}

var plainIdentifier = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]{1,64}$`)

func findingEvidence(f learning.Finding, rows []events.Event, ignored ...bool) FindingEvidence {
	facts, err := coraza.RuleFacts()
	return findingEvidenceWithFacts(f, rows, facts, err, ignored...)
}
func findingEvidenceWithFacts(f learning.Finding, rows []events.Event, facts map[int]coraza.RuleFact, factErr error, ignored ...bool) FindingEvidence {
	localIgnored := len(ignored) > 0 && ignored[0]
	out := FindingEvidence{Since: f.FirstSeen, Until: f.LastSeen, ProtocolOnly: true, Locations: []string{}, Families: []string{}, NameOnly: true, PlainNames: true, FactsAvailable: factErr == nil}
	locations, families, days := map[string]bool{}, map[string]bool{}, map[string]bool{}
	clients, localClients := map[string]bool{}, map[string]bool{}
	privateAddresses, userAgents, contentTypes := map[string]bool{}, map[string]bool{}, map[string]bool{}
	ids := []int{}
	rfiSentences, rfiBare := 0, false
	for _, r := range f.Rules {
		ids = append(ids, r.ID)
	}
	filter := events.Filter{Method: f.Method, PathPattern: f.Path, RuleIDs: ids, LimitKind: f.LimitKind, Since: f.FirstSeen, Until: f.LastSeen}
	for _, ev := range rows {
		if !filter.Matches(ev) || f.LastSeen.IsZero() {
			continue
		}
		out.Samples++
		// A missing flag in any RFI match is unknown, never false. A bare
		// value anywhere wins; unrelated rule matches cannot supply the flag.
		rfiSeen, allSpaces := false, true
		for _, m := range ev.Matches {
			// Only this finding's own 931120 fields count: a match in another
			// field of the same request belongs to another finding.
			if m.RuleID != 931120 || !rfiOwnField(f, m) {
				continue
			}
			rfiSeen = true
			if m.ValueSpaces == nil {
				allSpaces = false
			} else if !*m.ValueSpaces {
				allSpaces, rfiBare = false, true
			}
		}
		if rfiSeen && allSpaces && rfiFieldsCovered(f, ev) {
			rfiSentences++
		}
		if out.FirstSeen.IsZero() || ev.Time.Before(out.FirstSeen) {
			out.FirstSeen = ev.Time
		}
		if ev.Time.After(out.LastSeen) {
			out.LastSeen = ev.Time
		}
		days[ev.Time.UTC().Format(time.DateOnly)] = true
		if ev.AnomalyScore > 0 {
			out.ScoredSamples++
			out.MaxScore = max(out.MaxScore, ev.AnomalyScore)
		}
		local := learning.VerifiedLocalEvent(ev)
		if key := evidenceClientKey(ev.ClientIP); key != "" {
			clients[key] = true
			if local {
				localClients[key] = true
			}
		}
		if local {
			out.LocalSamples++
			privateAddresses[ev.ClientIP] = true
		}
		if claim := boundedClientClaim(ev.UserAgent); claim != "" {
			userAgents[claim] = true
		}
		if claim := boundedClientClaim(ev.ContentType); claim != "" {
			contentTypes[claim] = true
		}
		if learning.WithLogin(ev.HeaderNames) {
			out.LoginSamples++
		} else if !local {
			out.InternetNoLoginSamples++
		}
		requestFamilies := map[string]bool{}
		detections := 0
		requestScanner := false
		for _, m := range ev.Matches {
			// Evaluation rules and internal TX bookkeeping are not request detections.
			if !events.IsDetectionRule(m.RuleID) {
				continue
			}
			requestScanner = requestScanner || (m.RuleID >= 913000 && m.RuleID < 914000)
			// Every detection must be a whole-request protocol rule.
			if m.RuleID < 920000 || m.RuleID >= 921000 || len(m.Targets) == 0 {
				out.ProtocolOnly = false
			}
			for _, target := range m.Targets {
				collection, _, _ := strings.Cut(target, ":")
				switch collection {
				case "TX": // CRS stores derived protocol facts here (e.g. content_type).
				case "REQUEST_HEADERS", "REQUEST_HEADERS_NAMES", "REQUEST_PROTOCOL", "REQUEST_METHOD", "REQUEST_LINE", "REQUEST_URI", "REQUEST_URI_RAW", "REQUEST_FILENAME", "REQUEST_BASENAME":
				default:
					out.ProtocolOnly = false
				}
			}
			if !events.IsDetectionRule(m.RuleID) {
				continue
			}
			detections++
			family := facts[m.RuleID].Family
			if family == "" || factErr != nil {
				out.UnknownFamily = true
				family = fmt.Sprintf("unknown rule %d", m.RuleID)
			}
			requestFamilies[family] = true
			families[family] = true
			if len(m.Targets) == 0 {
				out.NameOnly = false
				out.PlainNames = false
				locations["not recorded"] = true
			}
			for _, target := range m.Targets {
				collection, name, _ := strings.Cut(target, ":")
				kind := "other"
				isName := false
				switch {
				case strings.HasPrefix(collection, "ARGS") && strings.HasSuffix(collection, "_NAMES"):
					kind = "field name"
					isName = true
				case strings.HasPrefix(collection, "ARGS"):
					kind = "field value"
				case strings.HasPrefix(collection, "REQUEST_HEADERS"):
					kind = "header"
				case strings.HasPrefix(collection, "REQUEST_URI") || collection == "REQUEST_FILENAME":
					kind = "URL"
				}
				out.NameOnly = out.NameOnly && isName
				out.PlainNames = out.PlainNames && isName && plainIdentifier.MatchString(name)
				if name != "" {
					kind += " · " + name
				}
				locations[kind] = true
			}
		}
		if detections == 0 {
			out.ProtocolOnly = false
			out.NameOnly = false
			out.PlainNames = false
		}
		if requestScanner || len(requestFamilies) > 1 || ev.AnomalyScore >= 10 || ((!local || localIgnored) && !learning.WithLogin(ev.HeaderNames)) {
			out.AttackSamples++
		} else {
			out.AppSamples++
		}
		if len(requestFamilies) > 1 {
			out.MultiFamily = true
			if !local {
				out.OutsideMultiFamily = true
				if !learning.WithLogin(ev.HeaderNames) {
					out.UnknownMultiFamily = true
				}
			}
		}
	}
	if rfiBare || (out.Samples > 0 && rfiSentences == out.Samples) {
		out.RFIValueSpaces = new(bool)
		*out.RFIValueSpaces = !rfiBare
	}
	out.ProtocolOnly = out.ProtocolOnly && out.Samples > 0 && factErr == nil
	out.NameOnly = out.NameOnly && out.Samples > 0 && factErr == nil
	out.PlainNames = out.PlainNames && out.Samples > 0 && factErr == nil
	out.Days = len(days)
	out.Clients = len(clients)
	out.LocalClients = len(localClients)
	for s := range locations {
		out.Locations = append(out.Locations, s)
	}
	sort.Strings(out.Locations)
	for s := range families {
		out.Families = append(out.Families, s)
	}
	sort.Strings(out.Families)
	for s := range privateAddresses {
		out.PrivateAddresses = append(out.PrivateAddresses, s)
	}
	sort.Strings(out.PrivateAddresses)
	for s := range userAgents {
		out.UserAgents = append(out.UserAgents, s)
	}
	sort.Strings(out.UserAgents)
	for s := range contentTypes {
		out.ContentTypes = append(out.ContentTypes, s)
	}
	sort.Strings(out.ContentTypes)
	out.UserAgentsMore = max(0, len(out.UserAgents)-3)
	out.ContentTypesMore = max(0, len(out.ContentTypes)-3)
	out.UserAgents = out.UserAgents[:min(3, len(out.UserAgents))]
	out.ContentTypes = out.ContentTypes[:min(3, len(out.ContentTypes))]
	return out
}

// rfiOwnField reports whether a 931120 match targets one of the finding's own
// 931120 argument fields.
func rfiOwnField(f learning.Finding, m engine.Match) bool {
	for _, r := range f.Rules {
		if r.ID != 931120 || r.Argument == "" {
			continue
		}
		for _, target := range m.Targets {
			collection, key, _ := strings.Cut(target, ":")
			if (collection == "ARGS" || collection == "ARGS_GET" || collection == "ARGS_POST") && fieldscope.Matches(r.Argument, key) {
				return true
			}
		}
	}
	return false
}

// The common event filter correlates path and rule IDs. A shape-based field
// recommendation additionally needs matches for this finding's own fields.
func rfiFieldsCovered(f learning.Finding, ev events.Event) bool {
	seen := false
	for _, r := range f.Rules {
		if r.ID != 931120 {
			continue
		}
		seen = true
		covered := false
		for _, m := range ev.Matches {
			if m.RuleID != r.ID {
				continue
			}
			for _, target := range m.Targets {
				collection, key, _ := strings.Cut(target, ":")
				if (collection == "ARGS" || collection == "ARGS_GET" || collection == "ARGS_POST") && r.Argument != "" && fieldscope.Matches(r.Argument, key) {
					covered = true
				}
			}
		}
		if !covered {
			return false
		}
	}
	return seen
}

func boundedClientClaim(s string) string {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	chars := []rune(clean)
	if len(chars) > 120 {
		return string(chars[:119]) + "…"
	}
	return clean
}

// Evidence only: consume the stored client_ip; never reinterpret proxy headers.
func evidenceClientKey(raw string) string {
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return ""
	}
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return ip.String()
}
