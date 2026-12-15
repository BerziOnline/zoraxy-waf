package service

import (
	"testing"

	"zoraxy-waf-plugin/internal/profiles"
)

// A line that lost its protocol variant switches the rule off
// for the whole request instead of only accepting the content-type label. The
// host's copy counts as modified, and re-applying the same version restores it.
func TestProfileModifiedSeesALostProtocolVariant(t *testing.T) {
	s, _ := learningService(t, 7)
	host := "chat.example.test"
	if _, err := s.ApplyProfile(host, "mattermost", true, s.Current().Revision); err != nil {
		t.Fatal(err)
	}
	p, _ := profiles.Get("mattermost")
	c := s.Current().Clone()
	at := -1
	for i, ex := range c.Exceptions {
		if ex.Host == host && ex.Protocol != "" {
			at = i
		}
	}
	if at < 0 {
		t.Fatal("the bundled Mattermost profile has no protocol variant line")
	}
	ap := c.Hosts[host].Profiles[0]
	if profileModified(c, host, ap, p, s.opts.Now()) {
		t.Fatal("fresh copy reported modified")
	}
	c.Exceptions[at].Protocol, c.Exceptions[at].MediaType = "", ""
	if !profileModified(c, host, ap, p, s.opts.Now()) {
		t.Fatal("lost protocol variant not seen")
	}
	if pr := profilePreview(c, host, p, s.opts.Now()); pr.Unchanged {
		t.Fatal("re-applying the same version would not restore the variant")
	}
}
