package admin

import (
	"errors"
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/alerts"
	"zoraxy-waf-plugin/internal/config"
)

// A stored token stays with its receiver only while the address stays.
func TestStoredTokenNeverFollowsANewURL(t *testing.T) {
	old := config.Default()
	old.Alerts.Sinks = []alerts.Sink{{ID: "a", URL: "https://chat.example/hooks/1", Token: "secret"}}
	same, moved := config.Default(), config.Default()
	same.Alerts.Sinks = []alerts.Sink{{ID: "a", URL: "https://chat.example/hooks/1", Token: "stored"}}
	moved.Alerts.Sinks = []alerts.Sink{{ID: "a", URL: "https://other.example/x", Token: "stored"}}
	keepSinkTokens(&same, old)
	keepSinkTokens(&moved, old)
	if same.Alerts.Sinks[0].Token != "secret" || moved.Alerts.Sinks[0].Token != "" {
		t.Fatalf("same=%q moved=%q", same.Alerts.Sinks[0].Token, moved.Alerts.Sinks[0].Token)
	}
}

// What is wrong with a configuration reaches the admin; other errors stay generic.
func TestValidationErrorsAreShown(t *testing.T) {
	c := config.Default()
	c.Learning.Days = 0
	if msg := safeConfigError(c.Validate()); !strings.Contains(msg, "learning") {
		t.Fatalf("validation text hidden: %q", msg)
	}
	if msg := safeConfigError(errors.New("open /var/lib/x: permission denied")); strings.Contains(msg, "/var/lib") {
		t.Fatalf("internal error shown: %q", msg)
	}
	if msg := safeConfigError(config.ErrNotInHistory); !strings.Contains(msg, "history") {
		t.Fatalf("history miss hidden: %q", msg)
	}
}
