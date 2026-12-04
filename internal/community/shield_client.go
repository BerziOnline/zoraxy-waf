package community

import (
	"context"
	"sort"
	"zoraxy-waf-plugin/internal/profiles"
)

// BindShield is called while admin routes are registered, before serving any
// request. The caller holds the policy lock for reconciliation only, never I/O.
// The sender never takes that lock while holding the client/queue locks.
func (c *Client) BindShield(run func(context.Context, bool) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed && c.shieldRun == nil {
		c.shieldRun = run
	}
}
func (c *Client) ReconcileShield(items []ShieldCandidate) error {
	if c.q == nil {
		return nil
	}
	err := c.q.Reconcile(items)
	if err != nil {
		c.recordDeliveryError(err)
	}
	return err
}
func (c *Client) SendShield(ctx context.Context) error {
	if c.q == nil || !c.q.Enabled() {
		return nil
	}
	_, err := c.q.SendOne(ctx)
	return err
}
func (c *Client) ShieldChoices() map[string]ShieldChoice {
	if c.q == nil {
		return map[string]ShieldChoice{}
	}
	return c.q.Choices()
}
func (c *Client) ChooseShield(id string, choice ShieldChoice) error {
	if c.q == nil {
		return ErrUnavailable
	}
	return c.q.Choose(id, choice)
}
func (c *Client) DismissShieldNotice() error {
	if c.q == nil {
		return ErrUnavailable
	}
	return c.q.DismissNotice()
}

// The signed catalogue has no fingerprint field. Reconstruct each published
// scope with the submitted base version, then compare the canonical fingerprint.
// A similar path or matching rule alone is never sufficient.
func catalogueContains(profiles []profiles.Profile, entry QueueEntry) bool {
	if entry.State != "sent" || entry.Fingerprint == "" {
		return false
	}
	for _, p := range profiles {
		if p.ID != entry.Proposal.Service {
			continue
		}
		for _, ex := range p.Exceptions {
			candidate := Proposal{Schema: ProposalSchema, Service: p.ID, ProfileVersion: entry.Proposal.ProfileVersion, Kind: "exception", Rules: ex.Rules, TargetClass: ex.TargetClass, Argument: ex.Argument, Method: ex.Method, Path: ex.Path, Protocol: ex.Protocol}
			_, fp, err := Preview(candidate)
			if err == nil && fp == entry.Fingerprint {
				return true
			}
		}
	}
	return false
}

func shieldServices(extra []profiles.Profile) []string {
	set := map[string]bool{}
	for _, p := range profiles.All() {
		set[p.ID] = true
	}
	for _, p := range extra {
		set[p.ID] = true
	}
	out := []string{}
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
