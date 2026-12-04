package alerts

import "testing"

func TestUploadLogOnly(t *testing.T) {
	for _, tc := range []struct {
		name, content, action string
		deliveries            int
	}{{"upload prefix", "upload", "allowed_partial", 0}, {"JSON prefix", "structured", "allowed_partial", 1}, {"upload block", "upload", "blocked", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			n, _, got := limitFixture(t)
			e := limitEvent("/upload")
			e.Reason = "body"
			e.UploadConfirmed = tc.content == "upload"
			e.ContentClass = tc.content
			e.Action = tc.action
			n.RecordLimit(e)
			limitTick(n)
			if len(*got) != tc.deliveries {
				t.Fatalf("deliveries=%d want %d", len(*got), tc.deliveries)
			}
		})
	}
}
