package service

import (
	"slices"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/fieldscope"
	"zoraxy-waf-plugin/internal/pathscope"
)

type FindingCommunity struct {
	Service string `json:"service"`
	Name    string `json:"name"`
	Token   string `json:"token"`
}

func findingCommunity(h HostStatus, f FindingView, cat community.ClientStatus) *FindingCommunity {
	if !cat.CatalogueReady || cat.CatalogueToken == "" {
		return nil
	}
	for _, raw := range cat.Profiles {
		// Only what Review and Apply accept: the offer for this build, newer than
		// the version the host has applied.
		p, ok := community.OfferedProfile(raw)
		if !ok {
			continue
		}
		at := slices.IndexFunc(h.AppliedProfiles, func(s ProfileState) bool { return s.ID == p.ID })
		if at < 0 || h.AppliedProfiles[at].Version >= p.Version {
			continue
		}
		covered := make([]bool, len(f.Rules))
		for _, ex := range p.Exceptions {
			if ex.Method != f.Method || !pathscope.Covers(ex.Path, f.Path) {
				continue
			}
			for i, r := range f.Rules {
				if slices.Contains(ex.Rules, r.ID) && (ex.Argument == "" || fieldscope.Matches(ex.Argument, r.Argument)) {
					covered[i] = true
				}
			}
		}
		if len(covered) > 0 && !slices.Contains(covered, false) {
			return &FindingCommunity{Service: p.ID, Name: p.Name, Token: cat.CatalogueToken}
		}
	}
	return nil
}
