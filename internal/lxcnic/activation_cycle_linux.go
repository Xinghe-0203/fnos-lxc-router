package lxcnic

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"time"
)

// Package-private, isolated rehearsal of one attach AND its mandatory
// removal while forwarding stays inhibited. There is no "keep attached"
// branch. Only tests assemble these boundaries. In particular the
// existing read-only Native.WithStoppedIdentity must never be used here.
type cycleLink struct {
	Identity, UCI                                [32]byte
	Revision                                     uint64
	HostNS, PeerNS, HostLinkNS, PeerLinkNS       uint64
	HostIndex, PeerIndex, HostIfLink, PeerIfLink int
	HostName, PeerName, HostMAC, PeerMAC         string
	HostKind, PeerKind                           string
	MTU                                          int
	// Independently pinned control path, host routes, DNS and bridge devices.
	Baseline [32]byte
	// Bind both actors and the one-time consent to the same OVS generation.
	Switch switchEndpoint
}

type cycleTarget struct {
	Intent portIntent
	Link   cycleLink
}

func (t cycleTarget) valid() bool {
	i, k := t.Intent, t.Link
	return i.valid() && k.Identity == i.Saved.Profile.Identity && k.Revision == i.Approved.Revision && k.UCI == i.Saved.Profile.UCI &&
		k.HostNS != 0 && k.PeerNS != 0 && k.HostNS != k.PeerNS && k.HostIndex == i.HostIndex &&
		k.HostLinkNS == k.PeerNS && k.PeerLinkNS == k.HostNS && k.HostKind == "veth" && k.PeerKind == "veth" &&
		k.PeerIndex > 1 && k.PeerIndex <= 2147483647 && k.HostIfLink == k.PeerIndex && k.PeerIfLink == k.HostIndex &&
		k.HostName == i.name() && k.PeerName == "eth0" && k.HostMAC == i.HostMAC && k.PeerMAC == i.Saved.Profile.Request.MAC && k.MTU == i.Pin.MTU &&
		k.Baseline != [32]byte{} && k.Switch.valid() && k.Switch.NetNS == k.HostNS
}

type cycleReview struct {
	Target    cycleTarget
	Challenge [32]byte
}

type cycleConsent struct {
	Consent
	OneIsolatedAttachAndRemove bool
}

// A distinct exclusive owner of an already isolated pair; release includes
// the owner's post-check. No path, runtime config, boot or link-up operation
// is supplied to the coordinator.
type cycleLease struct {
	epoch   [32]byte
	release func(context.Context) error
}

type cycleWitness struct {
	Epoch, Nonce, Watch                                                [32]byte
	Link                                                               cycleLink
	Isolated, AddressReserved, GuestServicesOff, IndependentManagement bool
}

type rollbackPlan struct {
	Hold            activationEnvelope
	Link            cycleLink
	Epoch, Approval [32]byte
	Until           time.Time
}

type rollbackWatch struct {
	Plan rollbackPlan
	ID   [32]byte
}

type guardedRows struct {
	Watch       rollbackWatch
	Rows        ownedRows
	ReplySHA256 [32]byte
}

// A separate supervisor must maintain isolation on timeout/lost control
// without this process. pin must durably record and read back the exact
// insert receipt before CAS removal. isolate only signals containment; never
// infer rows or delete by name. There is no retry or disarm operation.
type cycleRollback struct {
	arm     func(context.Context, rollbackPlan) (rollbackWatch, error)
	pin     func(context.Context, guardedRows, string) (guardedRows, error)
	remove  func(context.Context, guardedRows, withdrawalProposal) ([]byte, error)
	isolate func(context.Context, rollbackPlan) error
}

// These synchronous functions are contracts, not authentication or proof
// of process independence. An implementation must enforce bounded I/O and
// must not retry either mutation (including on timeouts or caller cancellation).
type isolatedCycle struct {
	review   func(context.Context, cycleReview) (cycleConsent, error)
	acquire  func(context.Context, cycleTarget) (cycleLease, error)
	witness  func(context.Context, [32]byte) (cycleWitness, error)
	read     cycleReader
	attach   cycleWriter
	recovery cycleRollback
}

func (c isolatedCycle) complete() bool {
	r := c.recovery
	return c.review != nil && c.acquire != nil && c.witness != nil && c.read != nil && c.attach != nil &&
		r.arm != nil && r.pin != nil && r.remove != nil && r.isolate != nil
}

func (c isolatedCycle) witnessed(ctx context.Context, t cycleTarget, epoch, watch [32]byte) bool {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} || ctx.Err() != nil {
		return false
	}
	got, err := c.witness(ctx, nonce)
	return err == nil && ctx.Err() == nil && got == (cycleWitness{epoch, nonce, watch, t.Link, true, true, true, true})
}

// run never releases or promotes a pending record. Even a fully witnessed
// cycle returns ErrPending with a diagnostic digest only; every incomplete
// path returns no digest. Review is outside both locks, and authorizes this
// fresh challenge and exact sealed transaction, not a prior profile approval.
func (c isolatedCycle) run(ctx context.Context, s storage, t cycleTarget) (proof [32]byte, result error) {
	var none [32]byte
	if ctx == nil || !c.complete() || !t.valid() {
		return none, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return none, err
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	i := t.Intent
	seal, err := sealActivation(i)
	if err != nil {
		return none, ErrActivationTopology
	}
	d, err := s.lock()
	if err != nil {
		return none, err
	}
	before, statErr := d.f.Stat()
	matches := statErr == nil && d.records[i.Approved.ID] == i.Saved && sameProfile(d, before, i.Saved)
	d.close()
	if !matches {
		return none, ErrChanged
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil || nonce == none || ctx.Err() != nil {
		return none, ErrReview
	}
	challenge := digest(struct {
		Scope       string
		Nonce, Hold [32]byte
		Link        cycleLink
	}{"fnos-lxc-isolated-attach-remove/v1", nonce, seal.Digest, t.Link})
	consent, err := c.review(ctx, cycleReview{t, challenge})
	if err != nil || ctx.Err() != nil || consent != (cycleConsent{Consent{challenge, true, true, true, true}, true}) {
		return none, ErrReview
	}
	d, err = s.lock()
	if err != nil {
		return none, err
	}
	defer d.close()
	if ctx.Err() != nil || d.records[i.Approved.ID] != i.Saved || !sameProfile(d, before, i.Saved) {
		return none, ErrChanged
	}
	var held os.FileInfo
	lease, err := c.acquire(ctx, t)
	if lease.release != nil {
		defer func() {
			closeCtx, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			if lease.release(closeCtx) != nil || closeCtx.Err() != nil || ctx.Err() != nil || (proof != none && !sameCycleHold(d, held, seal)) {
				proof, result = none, d.outcome(ErrLease)
			}
		}()
	}
	if err != nil || lease.release == nil || lease.epoch == none || !c.witnessed(ctx, t, lease.epoch, none) {
		return none, ErrLease
	}
	if _, err = c.read.observe(ctx, i, cutBefore, ownedRows{}); err != nil || !sameProfile(d, before, i.Saved) {
		return none, ErrChanged
	}
	if err = d.holdActivation(ctx, i); err != nil {
		return none, err
	}
	held, err = d.f.Stat()
	if err != nil || !sameCycleHold(d, held, seal) || ctx.Err() != nil {
		return none, ErrPending
	}
	plan := rollbackPlan{seal, t.Link, lease.epoch, challenge, time.Now().Add(15 * time.Second).UTC()}
	return c.round(ctx, d, &held, plan), ErrPending
}

func sameCycleHold(d *lockedDir, dir os.FileInfo, seal activationEnvelope) bool {
	h, err := d.readActivation()
	return err == nil && h == seal && sameProfile(d, dir, h.Pending.Intent.Saved)
}

// After dispatch, the caller's cancellation must not cancel isolation or
// verified cleanup. The independent watchdog remains mandatory: a local
// context or defer cannot protect against a crash or misbehaving adapter.
func (c isolatedCycle) round(parent context.Context, d *lockedDir, held *os.FileInfo, p rollbackPlan) (proof [32]byte) {
	var none [32]byte
	i := p.Hold.Pending.Intent
	t := cycleTarget{i, p.Link}
	stable := func() bool { return sameCycleHold(d, *held, p.Hold) }
	recovery, cancelRecovery := context.WithDeadline(context.Background(), p.Until)
	defer cancelRecovery()
	apply, cancelApply := context.WithTimeout(parent, 5*time.Second)
	defer cancelApply()
	defer func() {
		if proof == none {
			// An expired transaction must not suppress this signal.
			signal, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = c.recovery.isolate(signal, p)
		}
	}()
	watch, err := c.recovery.arm(apply, p)
	if err != nil || watch.Plan != p || watch.ID == none || watch.ID == p.Epoch || watch.ID == p.Approval || p.Epoch == p.Approval || apply.Err() != nil || recovery.Err() != nil {
		return none
	}
	tx, err := i.attach()
	if err != nil {
		return none
	}
	if _, err = c.read.observe(apply, i, cutBefore, ownedRows{}); err != nil ||
		!c.witnessed(apply, t, p.Epoch, watch.ID) || !stable() || apply.Err() != nil || recovery.Err() != nil {
		return none
	}
	raw, err := c.attach.attempt(apply, switchOrder{watch: watch}, func(ctx context.Context) bool {
		return apply.Err() == nil && recovery.Err() == nil && c.witnessed(ctx, t, p.Epoch, watch.ID) && stable()
	})
	if err != nil {
		return none
	}
	rows, err := tx.result(raw)
	if err != nil || !i.owns(rows) || recovery.Err() != nil {
		return none
	}
	bound := guardedRows{watch, rows, sha256.Sum256(raw)}
	// The independent supervisor gets the exact response first. A local
	// archive is not a substitute for its confirmation. Preserve valid
	// evidence even if the supervisor cannot acknowledge the pin.
	got, pinErr := c.recovery.pin(recovery, bound, string(raw))
	if !stable() || recovery.Err() != nil {
		return none
	}
	next, err := d.holdInsertion(recovery, bound, raw)
	if err != nil || pinErr != nil || got != bound {
		return none
	}
	// Exclusive creation modified the directory. Freeze the new cut for
	// all subsequent checks, including the controller's post-release check.
	*held = next
	if !stable() || recovery.Err() != nil {
		return none
	}
	after, err := c.read.observeReady(recovery, i, cutInserted, rows, func(ctx context.Context) bool {
		return stable() && c.witnessed(ctx, t, p.Epoch, watch.ID) && stable()
	})
	if err != nil {
		return none
	}
	undo, err := i.rollback(after)
	if err != nil || !c.witnessed(recovery, t, p.Epoch, watch.ID) || !stable() || recovery.Err() != nil {
		return none
	}
	raw, err = c.recovery.remove(recovery, bound, withdrawalProposal{after, sha256.Sum256(undo.request)})
	if err != nil {
		return none
	}
	if _, err = undo.result(raw); err != nil {
		return none
	}
	restored, err := c.read.observe(recovery, i, cutRemoved, rows)
	if err != nil || !uniqueOVSIDs(after.Current.Versions[0], after.Current.Versions[1], after.PortVersion,
		after.IntfVersion, restored.Current.Versions[0], restored.Current.Versions[1]) ||
		!c.witnessed(recovery, t, p.Epoch, watch.ID) || !stable() || recovery.Err() != nil || apply.Err() != nil {
		return none
	}
	return isolatedRemovalDigest(bound, after, restored)
}

func isolatedRemovalDigest(bound guardedRows, after, restored removalPin) [32]byte {
	return digest(struct {
		Scope             string
		Bound             guardedRows
		Inserted, Removed removalPin
	}{"fnos-lxc-isolated-removal-evidence/v1", bound, after, restored})
}
