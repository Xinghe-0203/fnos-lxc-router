package incuslocal

import "context"

// InspectSettled is for explicit local-admin reconciliation and diagnostics.
// It only issues GETs and does not change the client's in-memory quarantine.
// Require an idle dedicated project around two identical live observations.
func (c *Client) InspectSettled(ctx context.Context, r Record) (Status, error) {
	if r.Validate() != nil || r.UUID == "" {
		return Status{}, ErrRecord
	}
	if !c.mu.TryLock() {
		return Status{}, ErrBusy
	}
	defer c.mu.Unlock()
	if c.transport == nil || c.pending == nil {
		return Status{}, ErrUnavailable
	}
	idle := func() error {
		var groups map[string][]string
		if err := c.read(ctx, "/operations", &groups); err != nil {
			return err
		}
		// Even recently completed or unrelated operations must disappear
		// before this dedicated project can be treated as quiescent.
		if groups == nil || len(groups) != 0 {
			return ErrBusy
		}
		return nil
	}
	var first Status
	for pass := range 2 {
		arch, err := c.verifyBackend(ctx)
		if err != nil {
			return Status{}, err
		}
		if err := c.checkPool(ctx, r); err != nil {
			return Status{}, err
		}
		if pass == 0 {
			if err := idle(); err != nil {
				return Status{}, err
			}
		}
		st, err := c.observe(ctx, r, arch)
		if err != nil {
			return Status{}, err
		}
		if pass == 1 && first != st {
			return Status{}, ErrState
		}
		first = st
	}
	if err := idle(); err != nil {
		return Status{}, err
	}
	return first, nil
}
