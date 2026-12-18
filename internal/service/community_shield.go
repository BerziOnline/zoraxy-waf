package service

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/config"
)

func shieldReason(err error) string {
	switch {
	case errors.Is(err, community.ErrPrivateField):
		return "field name contains private data"
	case errors.Is(err, community.ErrQuery):
		return "path includes a query or fragment"
	case strings.Contains(err.Error(), "without inspection"):
		return "field is not inspected"
	default:
		return "pattern does not pass the privacy checks"
	}
}

// Applied profiles and an existing persisted choice remain authoritative when
// a catalogue expires. New arbitrary service IDs are never accepted.
func shieldAllowed(c config.Config, ex config.Exception, services []string, choice community.ShieldChoice) []string {
	allowed := append([]string{}, services...)
	applied := c.Hosts[ex.Host].Profiles
	if len(applied) > 1 {
		allowed = nil
	}
	for _, p := range applied {
		allowed = append(allowed, p.ID)
	}
	if len(applied) < 2 && choice.Service != "" {
		allowed = append(allowed, choice.Service)
	}
	slices.Sort(allowed)
	return slices.Compact(allowed)
}

// shieldAppliedPatterns uses the saved scope of the applied lines; a local
// Hide choice must not turn a literal profile line into a wildcard match.
func shieldAppliedPatterns(c config.Config, host, serviceID string, opt ShareOptions) map[string]bool {
	for _, ap := range c.Hosts[host].Profiles {
		if ap.ID != serviceID {
			continue
		}
		source := profileSource(ap.ID, ap.Version)
		patterns := map[string]bool{}
		for _, ex := range c.Exceptions {
			// Use the ID list only when a record lacks its own provenance.
			if ex.Host != host || (ex.Source != source && (ex.Source != "" || !slices.Contains(ap.ExceptionIDs, ex.ID))) {
				continue
			}
			p, err := savedProposal(c, ex.ID, serviceID, opt)
			if err != nil {
				continue
			}
			if _, fp, err := community.Preview(p); err == nil {
				patterns[fp] = true
			}
		}
		return patterns
	}
	return nil
}

func (s *Service) shieldCandidates(c config.Config, choices map[string]community.ShieldChoice) []community.ShieldCandidate {
	items := []community.ShieldCandidate{}
	opt := s.shareOptions(nil)
	services := s.community.Status().Services
	profileExceptionIDs := map[string]bool{}
	for _, h := range c.Hosts {
		for _, p := range h.Profiles {
			for _, id := range p.ExceptionIDs {
				profileExceptionIDs[id] = true
			}
		}
	}

	// Build the index only for app profiles with a proposal to compare, and
	// reuse it when multiple local exceptions use the same host and app.
	type profileKey struct{ host, service string }
	profilePatterns := map[profileKey]map[string]bool{}
	covered := func(host string, p community.Proposal) bool {
		key := profileKey{host, p.Service}
		patterns, ok := profilePatterns[key]
		if !ok {
			patterns = shieldAppliedPatterns(c, host, p.Service, opt)
			profilePatterns[key] = patterns
		}
		if len(patterns) == 0 {
			return false
		}
		_, fp, err := community.Preview(p)
		return err == nil && patterns[fp]
	}

	for _, ex := range c.Exceptions {
		if profileExceptionIDs[ex.ID] || strings.HasPrefix(ex.Source, "profile:") {
			continue
		}
		choice := choices[ex.ID]
		serviceID := choice.Service
		applied := c.Hosts[ex.Host].Profiles
		allowed := shieldAllowed(c, ex, services, choice)
		if len(applied) == 1 {
			serviceID = applied[0].ID
		} else if !slices.Contains(allowed, serviceID) {
			serviceID = ""
		}
		// Local-only digest detects edits even when sanitization keeps the same wire pattern.
		raw, _ := json.Marshal(ex)
		item := community.ShieldCandidate{ID: ex.ID, Services: allowed, Revision: fmt.Sprintf("%x", sha256.Sum256(raw))}
		if serviceID == "" {
			item.Reason = "App not recognised"
			if len(applied) > 1 {
				item.Reason = "Choose which app this pattern belongs to (optional)"
			}
		} else {
			localOpt := opt
			localOpt.Hide = choice.Hide
			p, err := savedProposal(c, ex.ID, serviceID, localOpt)
			if err != nil {
				item.Reason = shieldReason(err)
			} else if covered(ex.Host, p) {
				item.Reason = "Already in the app profile"
			} else {
				item.Proposal = p
			}
		}
		items = append(items, item)
	}
	return items
}
func (s *Service) runShield(ctx context.Context, send bool) error {
	s.applyMu.Lock()
	err := s.syncShield()
	s.applyMu.Unlock()
	if err != nil || !send {
		return err
	}
	// The immutable selected proposal may finish after a subsequent policy edit.
	// Network I/O must never hold the WAF policy/configuration lock.
	return s.community.SendShield(ctx)
}
func (s *Service) syncShield() error {
	if !s.community.Status().Configured {
		return nil
	}
	return s.community.ReconcileShield(s.shieldCandidates(s.Current(), s.community.ShieldChoices()))
}
func (s *Service) ChooseShield(id string, choice community.ShieldChoice) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if len(choice.Hide) > 256 {
		return community.ErrProposal
	}
	st := s.community.Status()
	c := s.Current()
	choices := s.community.ShieldChoices()
	for _, ex := range c.Exceptions {
		if ex.ID == id && choice.Service != "" && !slices.Contains(shieldAllowed(c, ex, st.Services, choices[id]), choice.Service) {
			return errors.New("Choose an app from the list.")
		}
	}
	if err := s.syncShield(); err != nil {
		return err
	}
	// A choice is allowed even when the current exception fails privacy checks.
	// Reconciliation keeps that item local; exclusion must always remain usable.
	if err := s.community.ChooseShield(id, choice); err != nil {
		return err
	}
	return s.syncShield()
}
