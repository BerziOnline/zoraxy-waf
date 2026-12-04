package community

// Test-only fixture for legacy spool migration and the bounded transport tests.
// There is deliberately no production enqueue API: Shield is the only writer.
func (q *Queue) Enqueue(p Proposal) (string, error) {
	wire, id, err := Preview(p)
	if err != nil {
		return "", err
	}
	p, err = ParseProposal(wire)
	if err != nil {
		return "", err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return "", ErrStore
	}
	if !q.state.Enabled {
		return "", ErrDisabled
	}
	now := q.now().Unix()
	keep := []QueueEntry{}
	for _, e := range q.state.Entries {
		if e.Created > now-30*86400 {
			keep = append(keep, e)
		}
	}
	q.state.Entries = keep
	for _, e := range keep {
		if e.Fingerprint == id {
			return id, nil
		}
	}
	if len(keep) >= MaxQueueEntries {
		return "", ErrFull
	}
	q.state.Entries = append(keep, QueueEntry{Fingerprint: id, Proposal: p, State: "pending", Created: now})
	if err = q.persist(); err != nil {
		return "", err
	}
	return id, nil
}
func (c *Client) Enqueue(p Proposal) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.q == nil {
		return "", ErrUnavailable
	}
	return c.q.Enqueue(p)
}
