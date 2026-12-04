package community

import (
	"encoding/json"
	"os"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/profiles"
)

func TestCatalogueVariantGolden(t *testing.T) {
	b, err := os.ReadFile("../../community/testdata/catalogue-variants.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name     string
		Variants []struct {
			Protocol  string `json:"protocol"`
			MediaType string `json:"media_type"`
		}
		Valid bool
	}
	if err = json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			c := catSample()
			p := &c.Profiles[0]
			p.Exceptions = nil
			for _, variant := range v.Variants {
				p.Exceptions = append(p.Exceptions, profiles.Exception{Rules: []int{920420}, Method: "GET", Path: "/api/view", Argument: "", TargetClass: "protocol", Reason: "Reviewed service exception.", Protocol: variant.Protocol, MediaType: variant.MediaType})
			}
			b, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ValidateCataloguePayload(b, time.Now())
			if (err == nil) != v.Valid {
				t.Fatalf("valid=%v: %v", v.Valid, err)
			}
		})
	}
}
