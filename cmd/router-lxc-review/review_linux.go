package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcreview"
	"fnos-router/internal/offlinerequest"
)

const reviewDir = "/var/lib/fnos-router-lxc/reviews"

type backend interface {
	Snapshot(context.Context, lxclocal.Request) (lxclocal.Snapshot, error)
	CompareAndRunBefore(context.Context, lxclocal.Request, lxclocal.Snapshot, time.Time) (lxclocal.Status, error)
}

// Production passes only fixed protected paths. No tombstone is an
// executable job. A failed write or fsync permanently consumes the slot.
func burn(dir, ticket string) error {
	sum := sha256.Sum256([]byte("fnos-router/local-once/v1\x00" + ticket))
	d, err := os.Open(dir)
	if err != nil {
		return offlinerequest.ErrUnavailable
	}
	defer d.Close()
	file, err := os.OpenFile(filepath.Join(dir, hex.EncodeToString(sum[:])), os.O_CREATE|os.O_WRONLY|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return offlinerequest.ErrUnavailable
	}
	_, err = file.WriteString("consumed\n")
	if errors.Join(err, file.Sync(), file.Close()) != nil || d.Sync() != nil {
		return offlinerequest.ErrUnavailable
	}
	return nil
}

type handler func(context.Context, []byte) ([]byte, error)

type terminal struct {
	backend    backend
	checkDisk  func(context.Context, string, uint32, uint32) (lxclocal.Prepared, error)
	operation  lxclocal.Request
	prepared   [32]byte      // independent local disk receipt, create or disk check only
	handoff    *runtimeInput // optional private output for the independent observer
	rendezvous func(context.Context, time.Time, string, handler) error
	consume    func(string) error
	confirm    func(context.Context, offlinerequest.Review) error
	// Re-check the originally selected manager after the user interaction.
	stillSame func() bool
}

func (t *terminal) current() bool {
	return t.stillSame() && (t.handoff == nil || t.handoff.empty())
}

// Proof is local to the administrator. The API receives only a receipt,
// never this subject commitment, target ID or revision.
type proof struct {
	Source       string `json:"source"`
	Action       string `json:"action"`
	State        string `json:"state"`
	Identity     string `json:"identity,omitempty"`
	Revision     uint64 `json:"revision,omitempty"`
	ObservedAtMS int64  `json:"observedAtMs"`
}

func (t *terminal) run(ctx context.Context) (proof, error) {
	ctx, cancel := context.WithTimeout(ctx, lxcreview.MaxWait-5*time.Second)
	defer cancel()
	op := t.operation
	diskOnly := op.Action == "prepared"
	if (op.Action == "create" || diskOnly) != (t.prepared != [32]byte{}) {
		return proof{}, offlinerequest.ErrUnavailable
	}
	if diskOnly {
		if t.checkDisk == nil || t.backend != nil || op.ID != "" || t.handoff != nil || !t.current() {
			return proof{}, offlinerequest.ErrUnavailable
		}
	} else if t.checkDisk != nil || t.backend == nil {
		return proof{}, offlinerequest.ErrUnavailable
	}
	action := offlinerequest.Action(op.Action)
	var first lxclocal.Snapshot
	var disk lxclocal.Prepared
	var checked time.Time
	local := offlinerequest.Local{
		Read: func(ctx context.Context, a offlinerequest.Action) (offlinerequest.Snapshot, error) {
			if a != action {
				return offlinerequest.Snapshot{}, offlinerequest.ErrInvalid
			}
			if diskOnly {
				// CheckPrepared reopens the unused managed tree under its
				// native lock. Never open the archive or use a web target.
				p, err := t.checkDisk(ctx, op.RootfsSHA256, op.Mapping.UIDBase, op.Mapping.GIDBase)
				if err != nil || p.Identity != t.prepared || p.Receiver == [32]byte{} ||
					p.RootfsSHA256 != op.RootfsSHA256 || p.Mapping != op.Mapping ||
					!checked.IsZero() && p != disk {
					return offlinerequest.Snapshot{}, offlinerequest.ErrUnavailable
				}
				disk, checked = p, time.Now()
				return offlinerequest.Snapshot{Identity: p.Identity, State: "disk-verified"}, nil
			}
			s, err := t.backend.Snapshot(ctx, op)
			if err != nil || s.PreparedIdentity != t.prepared {
				return offlinerequest.Snapshot{}, offlinerequest.ErrUnavailable
			}
			if t.handoff != nil && (!t.handoff.empty() || !firstCycle(op.Action, s.Revision)) {
				return offlinerequest.Snapshot{}, offlinerequest.ErrUnavailable
			}
			// Preserve the original opaque backend snapshot. Never reconstruct
			// the backend's unexported binding from public/local observation fields.
			if first.Revision == 0 {
				first = s
			} else if first != s {
				return offlinerequest.Snapshot{}, offlinerequest.ErrUnavailable
			}
			return offlinerequest.Snapshot{Identity: s.Identity, Revision: s.Revision, State: s.State,
				NoPending: true, Unheld: true}, nil
		},
		Ask: func(ctx context.Context, r offlinerequest.Review) (offlinerequest.Decision, error) {
			if !t.current() || t.confirm(ctx, r) != nil {
				return offlinerequest.Decision{}, offlinerequest.ErrDeclined
			}
			return offlinerequest.Decision{Item: r, Confirmed: true}, nil
		},
	}
	issued := time.Now()
	slot, ticket, err := offlinerequest.Open(ctx, action, local)
	if err != nil {
		return proof{}, err
	}
	deadline := issued.Add(offlinerequest.MaxAge)
	var result proof
	err = t.rendezvous(ctx, deadline, ticket, func(ctx context.Context, raw []byte) ([]byte, error) {
		if slot.Submit(raw) != nil || ctx.Err() != nil || t.consume(ticket) != nil {
			return nil, offlinerequest.ErrUnavailable
		}
		if err := slot.Validate(ctx); err != nil {
			return nil, err
		}
		// The only dispatch occurs inside this one accepted exchange, with
		// a newly verified peer and independent comparison under backend lock.
		if !t.current() {
			return nil, offlinerequest.ErrUnavailable
		}
		now := time.Now()
		if ctx.Err() != nil || now.Before(issued) || !now.Before(deadline) ||
			now.Round(0).Before(issued.Round(0)) || !now.Round(0).Before(deadline.Round(0)) {
			return nil, offlinerequest.ErrUnavailable
		}
		if diskOnly {
			// Validate has just re-read the same seal after the challenge.
			// Use that time, not the time of delivery. No instance command.
			receipt := lxcreview.Receipt{Action: action, State: "disk-verified", ObservedAtMS: checked.UnixMilli()}
			if checked.IsZero() || now.Before(checked) || now.Sub(checked) >= 30*time.Second ||
				!receipt.Valid(action, issued, now) {
				return nil, lxcreview.ErrUnknown
			}
			reply, err := lxcreview.Encode(raw, receipt)
			if err != nil {
				return nil, lxcreview.ErrUnknown
			}
			result = proof{Source: "native-lxc", Action: op.Action, State: receipt.State, ObservedAtMS: receipt.ObservedAtMS}
			return reply, nil
		}
		targetRevision := first.Revision
		if action != offlinerequest.Status {
			targetRevision++
			if targetRevision == 0 {
				return nil, offlinerequest.ErrUnavailable
			}
		}
		status, err := t.backend.CompareAndRunBefore(ctx, op, first, deadline)
		observed := time.Now()
		if err != nil || ctx.Err() != nil || status.ID != op.ID || status.Identity != first.Identity ||
			status.Revision != targetRevision || !t.current() || ctx.Err() != nil || time.Since(observed) >= 30*time.Second {
			return nil, lxcreview.ErrUnknown
		}
		when := observed.UnixMilli()
		reply, err := lxcreview.Encode(raw, lxcreview.Receipt{Action: action, State: status.State, ObservedAtMS: when})
		if err != nil {
			return nil, lxcreview.ErrUnknown
		}
		result = proof{"native-lxc", op.Action, status.State, hex.EncodeToString(status.Identity[:]), status.Revision, when}
		return reply, nil
	})
	if err != nil {
		return proof{}, err
	}
	return result, nil
}
