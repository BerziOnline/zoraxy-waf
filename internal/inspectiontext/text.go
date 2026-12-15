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

// LimitExplanation is the single wording source for notices and event details.
// Only an explicitly completed prefix inspection may claim checked input.
type Context struct {
	Suggestion      *fieldbudget.Suggestion
	CountIncomplete bool
	MeasurementOnly bool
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
		return "Only the start of the body was checked; " + outcome + ". Raise the host body limit to check the whole JSON/form body."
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
	case "json_depth":
		return "JSON nesting exceeds the inspection limit; " + outcome + ". Reduce nesting in the request."
	case "json_memory":
		return "JSON exceeds the inspection memory budget; " + outcome + ". Send a smaller request."
	}
	return ""
}
