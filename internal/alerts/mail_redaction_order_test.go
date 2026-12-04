package alerts

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

func TestMailScrubsBeforeTruncatingOrNormalizing(t *testing.T) {
	for _, password := range []string{strings.Repeat("LongSyntheticSecret-", 20), "Synthetic  Password  With  Spaces"} {
		srv, roots := newMailServer(t, func(s *mailServer) { s.starttls = true; s.auth = "PLAIN"; s.echo = true })
		m := srv.settings("starttls")
		m.Username = "waf"
		m.Password = password
		err := sendMail(context.Background(), m, "ops@example.com", testAlert, roots)
		if err == nil {
			t.Fatal("expected rejected login")
		}
		probes := []string{password, base64.StdEncoding.EncodeToString([]byte(password)), base64.StdEncoding.EncodeToString([]byte("\x00waf\x00" + password)), strings.Join(strings.Fields(password), " ")}
		for _, s := range probes {
			prefix := s
			if len(prefix) > 32 {
				prefix = prefix[:32]
			}
			if strings.Contains(err.Error(), prefix) {
				t.Fatal("a transformed or truncated credential prefix leaked")
			}
		}
	}
}
