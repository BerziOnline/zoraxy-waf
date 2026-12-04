package alerts

import (
	"strings"
	"testing"
	"time"
)

func TestCutNoticeMeasurement(t *testing.T) {
	a := reportAlert("partial", []LimitRow{{Host: "app.example", Method: "POST", Path: "/bulk", BodyCut: true, Counted: 6395, Limit: 1000, Reason: "body_fields", Action: "allowed_partial", Count: 1}}, 0, time.Time{}, time.Time{})
	if !strings.Contains(a.Message, "at least 6395 body fields, first 1000 checked;") {
		t.Fatal(a.Message)
	}
}
