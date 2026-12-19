package lxcnic

import (
	"context"
	"crypto/sha256"
	"slices"
	"sync/atomic"
	"time"
)

// No application entrypoint constructs this channel. The controller and its
// independent supervisor must each pin their own observation before arming.
// The caller cannot choose a method, path, row expression or request bytes.
type writeRole uint8

const (
	controllerInsert writeRole = iota + 1
	supervisorWithdraw
)

// The controller proposes a typed readback, not an RPC for the supervisor
// to forward. The supervisor must regenerate both the readback and the CAS.
type withdrawalProposal struct {
	Current removalPin
	Request [32]byte
}

func withdrawalFence(bound guardedRows, request [32]byte) [32]byte {
	return digest(struct {
		Bound   guardedRows
		Request [32]byte
	}{bound, request})
}

type switchOrder struct {
	watch   rollbackWatch
	current removalPin
	receipt [32]byte
	fence   [32]byte
}

func (o switchOrder) binding() guardedRows {
	return guardedRows{o.watch, o.current.Rows, o.receipt}
}

// A copy shares the same single attempt. The underlying pending journal
// (insert) or supervisor fence (withdraw) is already durable. This in-memory
// grant does NOT replace either of those records or authorize reopening.
type switchGrant struct {
	order switchOrder
	gate  *writeGate
}

type writeGate struct {
	order switchOrder
	check func(context.Context) bool
	used  atomic.Bool
}

type cycleWriter func(context.Context, switchGrant) ([]byte, error)

func (send cycleWriter) attempt(ctx context.Context, o switchOrder, check func(context.Context) bool) ([]byte, error) {
	if send == nil || ctx == nil || ctx.Err() != nil || check == nil {
		return nil, ErrPending
	}
	gate := &writeGate{order: o, check: check}
	defer gate.used.Store(true)
	return send(ctx, switchGrant{o, gate})
}

// Use the exact sealed recipe, never a stored request buffer. A rollback
// also binds to the insert response, fresh row versions, and the same
// before-send fence for both an ordinary stop and a lost controller.
func (o switchOrder) transaction(t cycleTarget, role writeRole) (portTransaction, error) {
	var none portTransaction
	var zero [32]byte
	p := o.watch.Plan
	hold, err := sealActivation(t.Intent)
	if err != nil || !t.valid() || p.Hold != hold || p.Link != t.Link ||
		o.watch.ID == zero || p.Epoch == zero || p.Approval == zero ||
		o.watch.ID == p.Epoch || o.watch.ID == p.Approval || p.Approval == p.Epoch ||
		p.Until != p.Until.UTC() || time.Until(p.Until) > 15*time.Second || time.Until(p.Until) <= 0 {
		return none, ErrPending
	}
	switch role {
	case controllerInsert:
		if o != (switchOrder{watch: o.watch}) {
			return none, ErrPending
		}
		return t.Intent.attach()
	case supervisorWithdraw:
		r := o.current
		before := t.Intent.Before.Versions
		if o.receipt == zero || o.fence == zero ||
			!slices.Equal(before[2:], r.Current.Versions[2:]) ||
			!uniqueOVSIDs(append(before[:], r.Current.Versions[0], r.Current.Versions[1], r.PortVersion, r.IntfVersion)...) {
			return none, ErrPending
		}
		tx, err := t.Intent.rollback(r)
		if err != nil || o.fence != withdrawalFence(o.binding(), sha256.Sum256(tx.request)) {
			return none, ErrPending
		}
		return tx, nil
	}
	return none, ErrPending
}

// Pair the observed generation and the wire operation. The separate
// read-only observer used by preflight cannot acquire a writing capability.
// In particular no production caller passes openLocalSwitch to this method.
func (open switchDial) isolatedChannel(before switchObservation, t cycleTarget, role writeRole) (cycleReader, cycleWriter) {
	read := open.observer(before, t.Intent)
	if read == nil || !t.valid() || before.Endpoint != t.Link.Switch ||
		(role != controllerInsert && role != supervisorWithdraw) {
		return nil, nil
	}
	// A channel, like the sealed intent it belongs to, has no second
	// chance. Even a fresh grant cannot redial it after an uncertain send.
	var spent atomic.Bool
	return read, func(ctx context.Context, grant switchGrant) ([]byte, error) {
		g := grant.gate
		if g == nil || !g.used.CompareAndSwap(false, true) || g.check == nil || g.order != grant.order ||
			ctx == nil || ctx.Err() != nil {
			return nil, ErrPending
		}
		tx, err := grant.order.transaction(t, role)
		if err != nil || !spent.CompareAndSwap(false, true) {
			return nil, ErrPending
		}
		// Never extend the parent's deadline, the scope of the challenge,
		// or the four-second local transport budget. One connection, one
		// Write: even a partial write is an unknown outcome, never a retry.
		until := grant.order.watch.Plan.Until
		ctx, stopPlan := context.WithDeadline(ctx, until)
		defer stopPlan()
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		if ctx.Err() != nil {
			return nil, ErrPending
		}
		conn, peer, err := open(ctx)
		if conn == nil {
			return nil, ErrPending
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		deadline, _ := ctx.Deadline()
		if err != nil || peer == nil || conn.SetDeadline(deadline) != nil {
			return nil, ErrPending
		}
		samePeer := func() bool {
			got, err := peer()
			return err == nil && got == before.Endpoint && ctx.Err() == nil && time.Now().Before(deadline)
		}
		// A connect may have blocked. Recheck the caller's evidence and
		// authoritative peer immediately before handing off the bytes.
		if !samePeer() || !g.check(ctx) || !samePeer() {
			return nil, ErrPending
		}
		n, err := conn.Write(tx.request)
		if err != nil || n != len(tx.request) || ctx.Err() != nil {
			return nil, ErrPending
		}
		raw, err := readSwitchFrame(conn)
		if err != nil || !samePeer() {
			return nil, ErrPending
		}
		if _, err = tx.result(raw); err != nil || ctx.Err() != nil {
			return nil, ErrPending
		}
		return raw, nil
	}
}
