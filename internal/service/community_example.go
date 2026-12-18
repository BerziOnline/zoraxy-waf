package service

import (
	"slices"
	"time"

	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
)

// Fixed, public example: generated through the same savedProposal + Preview
// pipeline as real saved exceptions. It is not a handwritten JSON template.
func CommunityExample() (SharePreview, error) {
	c := config.Default()
	c.Hosts["photos.example"] = config.HostOverride{Mode: config.ModeInherit, Profiles: []config.AppliedProfile{{ID: "immich", Version: 2}}}
	c.Exceptions = []config.Exception{{ID: "example", Host: "photos.example", Method: "POST", Path: "/api/auth/validateToken", RuleID: 920180, CreatedAt: time.Unix(1, 0), NoExpiry: true, Reason: "Public documentation example"}}
	p, err := savedProposal(c, "example", "")
	if err != nil {
		return SharePreview{}, err
	}
	body, fp, err := community.Preview(p)
	if err != nil {
		return SharePreview{}, err
	}
	return SharePreview{ExceptionID: "example", Service: p.Service, Body: string(body), Fingerprint: fp}, nil
}
func (s *Service) ShieldStatus() community.ClientStatus {
	// Refresh from policy if immediately available, but never wait for a save
	// or network request just to display status. The sender also reconciles.
	if s.applyMu.TryLock() {
		_ = s.syncShield() // ReconcileShield records failures
		s.applyMu.Unlock()
	}
	st := s.CommunityControl().Status()
	st.WithdrawnHits = withdrawnHits(s.Current(), st.Withdrawn)
	example, err := CommunityExample()
	return communityStatusWithExample(st, example, err)
}

func communityStatusWithExample(st community.ClientStatus, example SharePreview, err error) community.ClientStatus {
	if err != nil {
		if st.Error == "" {
			st.Error = "The sharing example is unavailable."
		}
	} else {
		st.Example = example.Body
	}
	return st
}

// Unlike Community(), this accessor never waits for the policy lock. Controls
// and read-only status must remain available during saves as well as delivery.
func (s *Service) CommunityControl() *community.Client { return s.community }

// withdrawnHits lists, per host and withdrawn line, the exceptions a profile
// (bundled or community) put there that the catalogue has since withdrawn.
// Only exceptions the profile still owns count: a line the admin moved to
// another host or wrote himself is his own.
func withdrawnHits(c config.Config, withdrawn []community.Withdrawal) []community.WithdrawnHit {
	out := []community.WithdrawnHit{}
	for _, w := range withdrawn {
		byHost := map[string][]string{}
		var hosts []string
		for _, ex := range c.Exceptions {
			if !sourceIs(ex.Source, w.Service) || ex.Method != w.Method || ex.Path != w.Path || ex.Argument != w.Argument || ex.Protocol != w.Protocol || !slices.Contains(w.Rules, ex.RuleID) {
				continue
			}
			if byHost[ex.Host] == nil {
				hosts = append(hosts, ex.Host)
			}
			byHost[ex.Host] = append(byHost[ex.Host], ex.ID)
		}
		slices.Sort(hosts)
		for _, h := range hosts {
			out = append(out, community.WithdrawnHit{Host: h, ExceptionIDs: byHost[h], Line: w})
		}
	}
	return out
}
