package events

import (
	"zoraxy-waf-plugin/internal/fieldbudget"
	"zoraxy-waf-plugin/internal/inspectiontext"
)

func (e Event) LimitExplanation(budget ...*fieldbudget.Suggestion) string {
	detail := inspectiontext.Context{}
	if len(budget) > 0 {
		detail.Suggestion = budget[0]
	}
	return e.limitExplanation(detail)
}

// LimitMeasurement is for an occurrence that already renders its remedy.
func (e Event) LimitMeasurement() string {
	return e.limitExplanation(inspectiontext.Context{MeasurementOnly: true})
}
func (e Event) limitExplanation(detail inspectiontext.Context) string {
	if e.Action == ActionError && e.timingMissing {
		return "The check did not finish; the older plugin version did not record why. " + inspectiontext.FailureOutcome(e.LimitAction)
	}
	detail.Chosen = e.chosenPartial()
	reason, count, limit := e.LimitKind(), e.BodyFields, e.FieldLimit
	if e.RuleBlock() {
		return inspectiontext.RuleBlock(reason, e.Action == ActionBlocked)
	}
	if reason == "fields" {
		reason = "body_fields"
		if e.URLFields > e.URLFieldLimit {
			reason, count, limit = "url_fields", e.URLFields, e.URLFieldLimit
		}
	}
	if reason == "body" {
		count, limit = e.ObservedBodyBytes, e.BodyLimitBytes
	}
	if reason == "body_wait" {
		count, limit = e.ObservedBodyBytes, 0
	}
	if e.Action == ActionError && reason != "time" && reason != "capacity" {
		return "The check failed. " + inspectiontext.FailureOutcome(e.LimitAction)
	}
	detail.CountIncomplete = reason != "url_fields" && (e.BodyCut || e.CountsIncomplete)
	return inspectiontext.LimitExplanation(reason, e.LimitAction, e.ContentClass, count, limit, e.WaitMS, e.InspectMS, e.TimeoutMS, detail)
}
