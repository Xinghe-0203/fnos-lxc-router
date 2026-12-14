package lxclocal

import (
	"context"
	"errors"
	"testing"
	"time"

	req "fnos-router/internal/offlinerequest"
)

// Test-only local approver. Neither validating a proposal nor possessing a
// ticket issues a command. A fresh, explicit operator choice remains required.
func TestReviewedLocalLifecycle(t *testing.T) {
	c, host, create := prepared(t)
	ctx := t.Context()
	var identity [32]byte
	for step, verb := range []req.Action{req.Create, req.Start, req.Stop} {
		op := Request{Action: string(verb), ID: create.ID}
		if step == 0 {
			op = create
		}
		until := time.Now().Add(req.MaxAge)
		original, err := c.Snapshot(ctx, op)
		must(t, err)
		if step == 0 {
			identity = original.Identity
		}
		if identity != original.Identity || original.Revision != uint64(step+1) {
			t.Fatal("incorrect review target")
		}
		asked := 0
		slot, ticket, err := req.Open(ctx, verb, req.Local{
			Read: func(ctx context.Context, a req.Action) (req.Snapshot, error) {
				snap, err := c.Snapshot(ctx, op)
				if err != nil || a != verb || snap != original {
					return req.Snapshot{}, ErrChanged
				}
				return req.Snapshot{State: snap.State, Identity: snap.Identity, Revision: snap.Revision, NoPending: true, Unheld: true}, nil
			},
			Ask: func(ctx context.Context, r req.Review) (req.Decision, error) {
				asked++
				return req.Decision{Item: r, Confirmed: r.Action == verb && r.Target.Identity == identity && r.Target.Revision == original.Revision}, nil
			},
		})
		must(t, err)
		bad, err := req.Proposal(ticket, req.Status)
		must(t, err)
		if err = slot.Submit(bad); !errors.Is(err, req.ErrInvalid) {
			t.Fatal("accepted changed proposal")
		}
		body, err := req.Proposal(ticket, verb)
		must(t, err)
		must(t, slot.Submit(body))
		must(t, slot.Validate(ctx))
		if asked != 1 || len(host.writes()) != step || slot.Validate(ctx) == nil {
			t.Fatal("validation executed or reused a ticket")
		}
		// Only this explicit local call crosses the mutation boundary.
		result, err := c.CompareAndRunBefore(ctx, op, original, until)
		must(t, err)
		other := *c
		observed, err := other.Inspect(ctx, op.ID)
		must(t, err)
		if observed.Status != result || observed.Identity != identity || observed.Revision != uint64(step+2) ||
			observed.State != []string{"stopped", "running", "stopped"}[step] || len(host.writes()) != step+1 {
			t.Fatal("unconfirmed lifecycle transition")
		}
	}
}
