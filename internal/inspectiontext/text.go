package inspectiontext

import (
	"fmt"
	"zoraxy-waf-plugin/internal/fieldbudget"
)

func duration(ms float64) string {
	if ms >= 100 {
		return fmt.Sprintf("%.1f s", ms/1000)
	}
	if ms > 0 && ms < 1 {
		return "<1 ms"
	}
	return fmt.Sprintf("%.0f ms", ms)
}

// FailureOutcome never infers delivery from the diagnostic HTTP status.
func FailureOutcome(action string) string {
	switch action {
	case "blocked", "fail_closed":
		return "Rejected, because this host blocks when the WAF fails; nothing reached the app."
	case "fail_open":
		return "Passed unchecked, because this host lets requests through when the WAF fails (fail-open)."
	default:
		return "Not checked — outcome unknown."
	}
}

// RuleBlock explains a request that also reached a limit, but that the rules
// refused for what they found in the checked part.
func RuleBlock(reason string, blocked bool) string {
	why, limit := "for its size", "the size limit"
	switch reason {
	case "fields":
		why, limit = "for its number of fields", "the field limit"
	case "body_wait":
		why, limit = "because the client stopped sending", "the interrupted transfer"
	case "json_depth", "json_memory":
		why, limit = "for its complex JSON", "the JSON limit"
	}
	if blocked {
		return "Blocked by a rule, not " + why + "; nothing reached the app."
	}
	return "A rule matched, not " + limit + "; not blocked (learning/report mode)."
}

// LimitExplanation is the single wording source for notices and event details.
// Only an explicitly completed prefix inspection may claim checked input.
type Context struct {
	Suggestion      *fieldbudget.Suggestion
	CountIncomplete bool
	MeasurementOnly bool
	Chosen          bool // the admin chose to check only the start of large app data
}

func LimitExplanation(reason, action, content string, count, limit int, wait, inspect float64, timeout int, options ...Context) string {
	var detail Context
	if len(options) > 0 {
		detail = options[0]
	}
	outcome := "inspection outcome unknown"
	partial := action == "allowed_partial"
	switch action {
	case "blocked", "fail_closed":
		outcome = "blocked; nothing reached the app"
	case "fail_open":
		outcome = "not checked; passed unchecked (fail-open)"
	case "would_block":
		outcome = "not blocked (learning/report mode)"
	case "allowed_partial":
		outcome = "passed with partial inspection"
	}
	switch reason {
	case "time", "capacity":
		detail := "the check never started"
		if reason == "time" && inspect > 0 {
			detail = "checked for " + duration(inspect)
			if timeout > 0 {
				detail += " and hit the " + duration(float64(timeout)) + " limit"
			} else {
				detail += " but did not finish"
			}
		}
		if reason == "capacity" {
			detail += "; too many requests were already waiting"
		}
		if wait > 0 {
			detail = "waited " + duration(wait) + " for its turn, then " + detail
		}
		outcome = FailureOutcome(action)
		advice := "If this repeats: give the WAF more CPU."
		if action == "fail_open" {
			advice = "If this repeats: give the WAF more CPU, or let this host block when the WAF fails."
		}
		return "WAF busy: " + detail + ". " + outcome + "\n" + advice
	case "client_share":
		// A decision about this client, whatever the host does when the WAF fails.
		waited := "Not checked"
		if wait >= 1 {
			waited += " after " + duration(wait)
		}
		outcome = "Passed unchecked (learning/report mode)."
		if action == "blocked" {
			outcome = "Rejected (HTTP 429); nothing reached the app."
		}
		return "WAF busy: one client had the most requests open, and the WAF could not keep up. " + waited + ". " + outcome +
			"\nThis can be harmless, for example scrolling fast through many images. If this repeats: give the WAF more CPU."
	case "body":
		if action == "blocked" || action == "fail_closed" {
			return "Body exceeds the host body limit; " + outcome + "."
		}
		if !partial {
			return "Body exceeds the host body limit; " + outcome + "."
		}
		if content == "upload" {
			return "First part checked (form fields and start of the file); rest of the file passed. Expected for uploads."
		}
		if detail.Chosen {
			return "Only the start of the body was checked, as set for this address or host; the rest passed unchecked."
		}
		return "Only the start of the body was checked; " + outcome + ". Raise the host body limit (at most 128 KiB) to check more of it."
	case "body_fields", "fields", "url_fields":
		label := "body fields"
		if reason == "url_fields" {
			label = "URL fields"
		}
		measurement := "Too many " + label
		if count > 0 {
			measurement = fmt.Sprintf("%d %s", count, label)
			if detail.CountIncomplete {
				measurement = "at least " + measurement
			}
		}
		if limit > 0 {
			if partial && reason != "url_fields" {
				measurement += fmt.Sprintf(", first %d checked", limit)
			} else {
				measurement += fmt.Sprintf(", limit %d", limit)
			}
		}
		text := measurement + "; " + outcome + "."
		if detail.MeasurementOnly {
			return text
		}
		advice := "To check more fields here: WAF → Events → this request."
		if detail.Suggestion != nil {
			advice = detail.Suggestion.Notice()
		}
		return text + " " + advice
	case "body_wait":
		sent := "before any of it arrived"
		if count > 0 {
			sent = fmt.Sprintf("after %d bytes", count)
		}
		return "The client stopped sending the body " + sent + ", so the WAF could not read the rest; " + outcome + ". Usually a slow or interrupted connection."
	case "missing_body":
		return "Zoraxy did not send the request body; " + outcome + ". Check body capture in Zoraxy."
	case "request_head":
		return "Method, address or headers are too long to check; " + outcome + ". Normal apps stay far below the limits: 32 KiB for the address, 32 KiB for all headers."
	case "json_depth":
		return "JSON is nested too deep to check to the end; " + outcome + ". Normal apps do not nest this deep."
	case "json_memory":
		return "JSON unpacks to more than the WAF can check in time; " + outcome + ". If your app needs this, raise the field limit for this address."
	}
	return ""
}
