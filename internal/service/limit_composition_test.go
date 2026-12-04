package service

import (
	"strconv"
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/config"
)

func TestCombinedLimitsResolveIndependently(t *testing.T) {
	s, _ := learningService(t, 7)
	if _, err := s.Apply(func(c *config.Config) error { c.MaxBodyKB = 1; c.MaxFields = 8; return nil }); err != nil {
		t.Fatal(err)
	}
	p := fieldPayload("app.example", "form", 9)
	p.Body = append(p.Body, []byte("&pad="+strings.Repeat("a", 2000))...)
	p.Header["Content-Length"] = []string{strconv.Itoa(len(p.Body))}
	callSniff(t, s, p)
	if st := status(t, s, "app.example"); st.Open != 2 {
		t.Fatalf("field and byte gaps need separate holds: %+v", st)
	}
	if _, err := s.Apply(func(c *config.Config) error {
		c.PathBudgets = []config.PathBudget{{ID: "raise", Host: "app.example", Method: "POST", Path: "/api", URLMaxFields: 16, BodyMaxFields: 16, CreatedAt: s.Now()}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if st := status(t, s, "app.example"); st.Open != 1 {
		t.Fatalf("raising fields must not resolve byte rejection: %+v", st)
	}
}
