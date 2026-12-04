package config

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestLimitPolicyFreshDefaults(t *testing.T) {
	c := Default()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{"url_field_overflow": "block", "field_overflow": "block_notify", "structured_oversize": "reject", "upload_oversize": "reject"} {
		if m[k] != want {
			t.Errorf("fresh %s=%v, want %v", k, m[k], want)
		}
	}
}

func TestLimitPolicyOldDecisions(t *testing.T) {
	for _, mode := range []string{ModeBlock, ModeLearn, ModeReport} {
		for _, overflow := range []string{FieldOverflowPrefix, FieldOverflowBlock} {
			for _, reject := range []bool{false, true} {
				raw := fmt.Sprintf(`{"schema_version":1,"mode":%q,"field_overflow":%q,"reject_oversize":%v,"max_body_kb":32,"hosts":{"opposite.example":{"mode":"inherit","field_overflow":%q},"inherit.example":{"mode":"inherit"}}}`, mode, overflow, reject, map[string]string{FieldOverflowBlock: FieldOverflowPrefix, FieldOverflowPrefix: FieldOverflowBlock}[overflow])
				c, err := parse([]byte(raw), true)
				if err != nil {
					t.Fatal(err)
				}
				if err := c.Validate(); err != nil {
					t.Fatal(err)
				}
				for _, host := range []string{"other.example", "inherit.example", "opposite.example"} {
					e := c.Effective(host, "")
					wantOverflow := overflow
					if host == "opposite.example" {
						wantOverflow = map[string]string{FieldOverflowBlock: FieldOverflowPrefix, FieldOverflowPrefix: FieldOverflowBlock}[overflow]
					}
					if e.Mode != mode || e.FieldOverflow != wantOverflow || e.RejectOversize != reject || e.MaxBodyKB != 32 {
						t.Fatalf("migration changed old decision: %+v", e)
					}
					b, _ := json.Marshal(c)
					var m struct {
						URL        string `json:"url_field_overflow"`
						Structured string `json:"structured_oversize"`
						Upload     string `json:"upload_oversize"`
						Hosts      map[string]struct {
							URL string `json:"url_field_overflow"`
						} `json:"hosts"`
					}
					if err := json.Unmarshal(b, &m); err != nil {
						t.Fatal(err)
					}
					wantURL := "prefix"
					if overflow == FieldOverflowBlock {
						wantURL = "block"
					}
					if m.URL != wantURL || m.Structured != "legacy" || m.Upload != "legacy" {
						t.Fatalf("missing explicit upgrade policy: %s", b)
					}
					hostURL := m.Hosts[host].URL
					if hostURL == "" {
						hostURL = m.URL
					}
					wantURL = "prefix"
					if wantOverflow == FieldOverflowBlock {
						wantURL = "block"
					}
					if hostURL != wantURL {
						t.Fatalf("host migration changed URL: %s %s", host, b)
					}
				}
			}
		}
	}
	c, err := parse([]byte(`{"schema_version":1}`), true)
	if err != nil {
		t.Fatal(err)
	}
	if c.MaxBodyKB != 64 || c.FieldOverflow != FieldOverflowPrefix {
		t.Fatalf("pre-setting defaults changed: %+v", c)
	}
}

func TestLimitPolicyRejectInvalidKeys(t *testing.T) {
	for _, raw := range []string{`{"url_field_overflow":"notify"}`, `{"structured_oversize":"ignore"}`, `{"upload_oversize":"allow"}`, `{"hosts":{"a.example":{"mode":"inherit","url_field_overflow":"block_notify"}}}`, `{"url_fields_overflow":"block"}`} {
		c, err := parse([]byte(raw), true)
		if err == nil {
			err = c.Validate()
		}
		if err == nil {
			t.Errorf("invalid config accepted: %s", raw)
		}
	}
}
