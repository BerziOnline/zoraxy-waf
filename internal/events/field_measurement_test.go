package events

import (
	"strings"
	"testing"
)

func TestIncompleteFieldMeasurement(t *testing.T) {
	for _, ev := range []Event{{BodyCut: true}, {CountsIncomplete: true}} {
		ev.BodyFields = 6395
		ev.FieldLimit = 1000
		ev.InspectionLimit = "fields"
		ev.LimitAction = "allowed_partial"
		if text := ev.LimitExplanation(); !strings.HasPrefix(text, "at least 6395 body fields, first 1000 checked;") {
			t.Error(text)
		}
	}
}
