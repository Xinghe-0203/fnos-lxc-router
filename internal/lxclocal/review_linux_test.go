package lxclocal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	req "fnos-router/internal/offlinerequest"
)

// Test-only local approver. Neither validating a proposal nor possessing a
// ticket issues a command. A fresh, explicit operator choice remains required.
func TestReviewedLocalLifecycle(t *testing.T) {
	c, host, create := fixture(t)
	ctx := t.Context()
	m := create.Mapping
	receiver, err := c.Receiver(ctx, m.UIDBase, m.GIDBase)
	must(t, err)
	// The same boundaries as the seed tool: a newly staged synthetic
	// OpenWrt tree, independent readback, then no approval carried forward.
	must(t, c.WithReviewedMapping(ctx, create.RootfsSHA256, m.UIDBase, m.GIDBase, receiver, guest))
	p, err := c.CheckPrepared(ctx, create.RootfsSHA256, m.UIDBase, m.GIDBase)
	must(t, err)
	if p.Identity == [32]byte{} || p.Receiver != receiver || len(host.calls) != 0 {
		t.Fatal("unverified seed or unexpected tool call")
	}
	var identity [32]byte
	var writes []string
	for step, verb := range []req.Action{req.Create, req.Status, req.Start, req.Status, req.Stop, req.Status} {
		op := Request{Action: string(verb), ID: create.ID}
		var expectedDisk [32]byte
		if step == 0 {
			op = create
			expectedDisk = p.Identity
		}
		until := time.Now().Add(req.MaxAge)
		original, err := c.Snapshot(ctx, op)
		must(t, err)
		if step == 0 {
			identity = original.Identity
		}
		if identity != original.Identity || identity == p.Identity || original.PreparedIdentity != expectedDisk || original.Revision != uint64(len(writes)+1) {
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
		wrong := req.Status
		if verb == req.Status {
			wrong = req.Start
		}
		bad, err := req.Proposal(ticket, wrong)
		must(t, err)
		if err = slot.Submit(bad); !errors.Is(err, req.ErrInvalid) {
			t.Fatal("accepted changed proposal")
		}
		body, err := req.Proposal(ticket, verb)
		must(t, err)
		must(t, slot.Submit(body))
		must(t, slot.Validate(ctx))
		if asked != 1 || !slices.Equal(host.writes(), writes) || slot.Validate(ctx) == nil || slot.Submit(body) == nil {
			t.Fatal("validation executed or reused a ticket")
		}
		// Only this explicit local call crosses the mutation boundary.
		result, err := c.CompareAndRunBefore(ctx, op, original, until)
		must(t, err)
		if verb != req.Status {
			writes = append(writes, op.Action)
		}
		other := *c
		observed, err := other.Inspect(ctx, op.ID)
		must(t, err)
		state := "stopped"
		if len(writes) == 2 {
			state = "running"
		}
		if observed.Status != result || observed.Identity != identity || observed.Revision != uint64(len(writes)+1) ||
			observed.State != state || observed.RootfsSHA256 != p.RootfsSHA256 || !observed.NoNIC || !slices.Equal(host.writes(), writes) {
			t.Fatal("unconfirmed lifecycle transition")
		}
		if step == 0 {
			if _, err = other.CheckPrepared(ctx, create.RootfsSHA256, m.UIDBase, m.GIDBase); err == nil {
				t.Fatal("created disk still available to another instance")
			}
			if _, err = other.CompareAndRunBefore(ctx, op, original, until); err == nil || !slices.Equal(host.writes(), writes) {
				t.Fatal("replayed creation issued another command")
			}
		}
	}
	if !slices.Equal(writes, []string{"create", "start", "stop"}) || host.running {
		t.Fatal("not a single normal-shutdown lifecycle")
	}
}

func TestReviewRefusesSameRecipeDifferentDiskOrReceiver(t *testing.T) {
	for _, change := range []string{"fresh-disk", "receiver"} {
		t.Run(change, func(t *testing.T) {
			c, h, op := prepared(t)
			ctx, m := t.Context(), op.Mapping
			before, err := c.Snapshot(ctx, op)
			must(t, err)
			prior := filepath.Join(t.TempDir(), "prior")
			if change == "fresh-disk" {
				// Identical recipe, owner mapping and receiver, but a new
				// tree and seal. Retain the original for comparison.
				must(t, os.Rename(c.prep(op.RootfsSHA256), prior))
				must(t, c.WithPreparedMapping(ctx, op.RootfsSHA256, m.UIDBase, m.GIDBase, guest))
			} else {
				// No content or seal change. Only the receiver's records
				// directory was replaced after review.
				path := filepath.Join(c.root, "records")
				must(t, os.Rename(path, prior))
				must(t, os.Mkdir(path, 0700))
			}
			fresh, err := c.Snapshot(ctx, op)
			must(t, err)
			if fresh.PreparedIdentity == before.PreparedIdentity || fresh.PreparedIdentity == [32]byte{} {
				t.Fatal("prepared handoff did not bind disk and receiver")
			}
			edited := before
			edited.PreparedIdentity = fresh.PreparedIdentity
			for _, stale := range []Snapshot{before, edited} {
				got, err := c.CompareAndRunBefore(ctx, op, stale, time.Now().Add(30*time.Second))
				if err != ErrChanged || got != (Status{}) || len(h.calls) != 0 || !absent(c.meta(op.ID, ".pending")) {
					t.Fatal("stale prepared disk reached mutation boundary", err)
				}
			}
		})
	}
}

func TestCreateRechecksHandoffAtFinalReadback(t *testing.T) {
	for _, change := range []string{"tree", "seal", "seed", "receiver"} {
		t.Run(change, func(t *testing.T) {
			c, h, op := prepared(t)
			ctx := t.Context()
			snap, err := c.Snapshot(ctx, op)
			must(t, err)
			h.after = func(action string) {
				if action != "info" || h.reads != 4 {
					return
				}
				if absent(c.meta(op.ID, ".json")) || absent(c.meta(op.ID, ".pending")) {
					t.Fatal("not in final readback")
				}
				switch change {
				case "tree":
					file := filepath.Join(c.guestDir(op.Mapping), op.ID, "etc/openwrt_release")
					must(t, os.WriteFile(file, []byte("late guest change"), 0600))
				case "seal":
					file := filepath.Join(c.prep(op.RootfsSHA256), "seal.json")
					var s seal
					must(t, c.readJSON(file, &s))
					s.Nonce = NewID()
					must(t, writeJSON(file, s, true))
				case "seed":
					must(t, os.WriteFile(filepath.Join(c.prep(op.RootfsSHA256), "seed"), []byte("modified"), 0600))
				case "receiver":
					lock := filepath.Join(c.root, ".lock")
					must(t, os.Rename(lock, lock+".prior"))
					must(t, os.WriteFile(lock, nil, 0600))
				}
			}
			result, err := c.CompareAndRunBefore(ctx, op, snap, time.Now().Add(30*time.Second))
			if err != ErrPending || result != (Status{}) || h.reads != 4 || absent(c.meta(op.ID, ".pending")) ||
				!slices.Equal(h.writes(), []string{"create"}) {
				t.Fatal("lost prepared binding was acknowledged or retried", err)
			}
			if _, err = c.Snapshot(ctx, Request{Action: "start", ID: op.ID}); err != ErrPending {
				t.Fatal("unconfirmed creation allowed a start")
			}
		})
	}
}
