package service

import (
	"errors"
	"testing"
	"zoraxy-waf-plugin/internal/community"
)

func TestIntegrationExamplePreservesStatusError(t *testing.T) {
	for _, existing := range []string{"Storage is unavailable.", ""} {
		got := communityStatusWithExample(community.ClientStatus{Error: existing}, SharePreview{}, errors.New("example failed"))
		want := existing
		if want == "" {
			want = "The sharing example is unavailable."
		}
		if got.Error != want {
			t.Errorf("existing %q replaced with %q", existing, got.Error)
		}
	}
	got := communityStatusWithExample(community.ClientStatus{Error: "Storage is unavailable."}, SharePreview{Body: "{}"}, nil)
	if got.Error != "Storage is unavailable." || got.Example != "{}" {
		t.Fatal(got)
	}
}
