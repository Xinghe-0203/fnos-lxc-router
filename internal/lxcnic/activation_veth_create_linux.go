package lxcnic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	vethCreatePendingName = ".veth-create-pending"
	vethCreateSchema      = "fnos-lxc-veth-create-pending/v1"
)

// The independent native owner and watchdog must already hold this
// generation. Device slots are empty before birth. An ordinary stopped
// lease, profile approval, or a button in the panel cannot supply it.
type vethCreatePlan struct {
	Owner      vethOwner
	Init, Root vethNode
	Ends       [2]vethEndNodes // namespace and dedicated route socket only
	PeerIDs    [2]uint32       // independently read, already present in each namespace
	Watch      [32]byte
	Until      time.Time
}

func (p vethCreatePlan) valid() bool {
	o, t := p.Owner, p.Owner.Target
	g := vethGeneration{p.Owner, p.Init, p.Root, p.Ends}
	if !t.valid() || o.PID <= 1 || o.PID == t.Link.Switch.PID || o.Born == 0 || o.Epoch == [32]byte{} ||
		o.InitGeneration == [32]byte{} || !g.validCustody(false) ||
		p.Watch == [32]byte{} || p.Watch == o.Epoch || p.Watch == o.InitGeneration ||
		p.Until.IsZero() || p.Until != p.Until.UTC() {
		return false
	}
	for i, e := range t.Link.vethEnds() {
		if p.Ends[i].NS.Ino != e.ns || p.PeerIDs[i] > math.MaxInt32 {
			return false
		}
	}
	return p.Ends[0].NS.Dev == p.Ends[1].NS.Dev
}

type vethCreateReview struct {
	Plan      vethCreatePlan
	Challenge [32]byte
}
type vethCreateConsent struct {
	Challenge              [32]byte
	OneUnpublishedDownPair bool
}

// This is an independent, synchronous verification of the exact watched
// pre-create plan, no preexisting endpoints and containment. The numeric fd
// is valid in this process only, and the owner must keep the pinned peer
// descriptor open in the same table until exchange completes.
type vethVacant struct {
	Review              vethCreateReview
	HostPort, GuestFD   uint32
	Reserved, Contained bool
}

func (v vethVacant) wire(r vethCreateReview, seq uint32) []byte {
	if v.Review != r || !v.Reserved || !v.Contained || v.HostPort == 0 {
		return nil
	}
	return vethCreateWire(r.Plan.Owner.Target, v.GuestFD, seq)
}

type vethCreateHold struct {
	Schema string
	Review vethCreateReview
	Wire   [32]byte
}

type vethCreateEnvelope struct {
	Record vethCreateHold
	Digest [32]byte
}

type vethCreateFence struct {
	file   *os.File
	digest [32]byte
	stable func() bool
}

func (d *lockedDir) holdVethCreate(ctx context.Context, r vethCreateReview, request []byte) (*vethCreateFence, error) {
	if ctx.Err() != nil || d.hold != "" || !d.sameActivationCatalog() {
		return nil, ErrPending
	}
	saved := r.Plan.Owner.Target.Intent.Saved
	h := vethCreateHold{vethCreateSchema, r, sha256.Sum256(request)}
	want := vethCreateEnvelope{h, digest(h)}
	name := filepath.Join(d.dir, vethCreatePendingName)
	var dir, entry os.FileInfo
	f := &vethCreateFence{digest: want.Digest}
	// Keep the original marker inode open through dispatch and until the
	// last containment check. Same bytes on a replacement do not count.
	f.stable = func() bool {
		var got vethCreateEnvelope
		if dir == nil || entry == nil || ctx.Err() != nil || !sameProfile(d, dir, saved) ||
			d.readJSON(vethCreatePendingName, &got) != nil || got != want {
			return false
		}
		now, err := f.file.Stat()
		current, e := os.Lstat(name)
		return err == nil && e == nil && sameVethMarker(entry, now) && sameVethMarker(entry, current) &&
			sameProfile(d, dir, saved) && ctx.Err() == nil
	}
	d.hold = vethCreatePendingName
	err := d.createJSON(vethCreatePendingName, want, func() bool {
		fd, err := syscall.Openat(d.fd(), vethCreatePendingName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			return false
		}
		f.file = os.NewFile(uintptr(fd), name)
		entry, err = f.file.Stat()
		if err != nil || entry.Mode() != 0600 {
			return false
		}
		dir, err = d.f.Stat()
		return err == nil && f.stable()
	})
	if err != nil || !f.stable() {
		if f.file != nil {
			_ = f.file.Close()
		}
		return nil, ErrPending
	}
	return f, nil
}

func sameVethMarker(pinned, now os.FileInfo) bool {
	return now.Mode() == 0600 && now.Size() == pinned.Size() &&
		switchIdentity(now) == switchIdentity(pinned) &&
		now.Sys().(*syscall.Stat_t).Mtim == pinned.Sys().(*syscall.Stat_t).Mtim
}

type vethCreateReceipt struct{ Hold, Ack [32]byte }

// Keeper's separately retained birth and fresh readback from continuous
// descriptors, never a lookup by name or a reconstructed ACK. Evidence is
// a dual-end read-only preflight of the isolated, still-detached pair.
type vethBirth struct {
	Receipt    vethCreateReceipt
	Generation vethGeneration
	PeerIDs    [2]uint32
	Evidence   [32]byte
}

func (b vethBirth) valid(p vethCreatePlan, r vethCreateReceipt) bool {
	g := b.Generation
	if b.Receipt != r || b.PeerIDs != p.PeerIDs || b.Evidence == [32]byte{} || g.Owner != p.Owner ||
		g.Init != p.Init || g.Root != p.Root || !g.valid(p.Owner.Target, p.Owner.Epoch) {
		return false
	}
	for i, e := range g.Ends {
		if e.NS != p.Ends[i].NS || e.Route != p.Ends[i].Route {
			return false
		}
	}
	return true
}

// This is a proposed object for an independent reconciliation process to
// inspect, not authority to delete by index, compare-and-delete, or power
// off a namespace. There is no Linux deletion codec in this package.
type vethCleanupProposal struct {
	Plan  vethCreatePlan
	Birth vethBirth
}

// The reader is only usable inside the synchronous borrow. The creator
// receives readbacks, not the owner's file handles or switching authority.
type readHeldVethBirth func() (vethBirth, error)

// The native provider arms an independent capture before final vacancy.
// Implementations must honor cancellation and never resubmit a request.
type vethCreator struct {
	armBirth       func(context.Context, vethVacant, []byte, *vethCreateFence) error
	review         func(context.Context, vethCreateReview) (vethCreateConsent, error)
	vacant         func(context.Context, vethCreateReview) (vethVacant, error)
	exchange       func(context.Context, vethVacant, []byte) (int, vethAnswer, error)
	withBirth      func(context.Context, *vethCreateFence, vethCreateReceipt, func(readHeldVethBirth) bool) bool
	recordProposal func(context.Context, vethCleanupProposal) error
	// Only an independently provisioned native owner sets this continuation.
	transfer func(context.Context, *vethCreateFence, vethTransferOffer)
	contain  func(context.Context, vethCreateReview) error
}

// run permits one allocation in the exact pre-reviewed generation.
// All responses after the first possible side effect are ErrPending, even
// with matching ACK and independently verified, archived cleanup proposal.
func (c vethCreator) run(ctx context.Context, s storage, p vethCreatePlan) (proof [32]byte, result error) {
	var none [32]byte
	if ctx == nil || ctx.Err() != nil || !p.valid() || time.Until(p.Until) > 90*time.Second || time.Until(p.Until) <= 0 ||
		c.review == nil || c.vacant == nil || c.exchange == nil || c.withBirth == nil ||
		c.recordProposal == nil || c.contain == nil {
		return none, ErrInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, p.Until)
	defer cancel()
	saved := p.Owner.Target.Intent.Saved
	d, err := s.lock()
	if err != nil {
		return none, err
	}
	before, err := d.f.Stat()
	exact := err == nil && d.records[saved.Profile.Request.ID] == saved && sameProfile(d, before, saved)
	d.close()
	if !exact {
		return none, ErrChanged
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil || nonce == none || ctx.Err() != nil {
		return none, ErrReview
	}
	r := vethCreateReview{p, digest(struct {
		Scope string
		Nonce [32]byte
		Plan  vethCreatePlan
	}{
		"fnos-lxc-own-one-unpublished-down-veth/v1", nonce, p,
	})}
	if r.Challenge == none || r.Challenge == p.Owner.Epoch || r.Challenge == p.Watch {
		return none, ErrReview
	}
	yes, err := c.review(ctx, r)
	if err != nil || ctx.Err() != nil || yes != (vethCreateConsent{r.Challenge, true}) {
		return none, ErrReview
	}
	d, err = s.lock()
	if err != nil {
		return none, err
	}
	defer d.close()
	if ctx.Err() != nil || d.records[saved.Profile.Request.ID] != saved || !sameProfile(d, before, saved) {
		return none, ErrChanged
	}
	first, err := c.vacant(ctx, r)
	seq := binary.NativeEndian.Uint32(nonce[:4]) | 1
	wire := first.wire(r, seq)
	if err != nil || wire == nil || ctx.Err() != nil || !sameProfile(d, before, saved) {
		return none, ErrChanged
	}
	// Even an uncertain marker write must notify the independent guard.
	// Only a signal is attempted here. The guard's containment is required
	// independently of this process, including if no defer ever executes.
	var fence *vethCreateFence
	defer func() {
		if fence != nil {
			defer fence.file.Close()
		}
		stop, finish := context.WithTimeout(context.Background(), time.Second)
		defer finish()
		if c.contain(stop, r) != nil || stop.Err() != nil ||
			(proof != none && (fence == nil || !fence.stable())) || ctx.Err() != nil {
			proof, result = none, ErrPending
		}
	}()
	fence, err = d.holdVethCreate(ctx, r, wire)
	if err != nil {
		return none, ErrPending
	}
	stable := fence.stable
	// Never ask an external party to arm between the last vacancy
	// observation and the send. It receives no dispatch permission.
	if c.armBirth != nil && (c.armBirth(ctx, first, bytes.Clone(wire), fence) != nil || !stable()) {
		return none, ErrPending
	}
	current, err := c.vacant(ctx, r)
	if err != nil || current != first || !stable() {
		return none, ErrPending
	}
	apply, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	if apply.Err() != nil {
		return none, ErrPending
	}
	toSend := bytes.Clone(wire)
	n, answer, err := c.exchange(apply, first, toSend)
	done := apply.Err() == nil
	stop()
	if err != nil || !done || n != len(wire) || !bytes.Equal(toSend, wire) ||
		!vethCreateAck(answer, wire, first.HostPort) || !stable() {
		return none, ErrPending
	}
	receipt := vethCreateReceipt{fence.digest, sha256.Sum256(answer.raw)}
	var proposal vethCleanupProposal
	if !c.withBirth(ctx, fence, receipt, func(read readHeldVethBirth) bool {
		b, err := read()
		if err != nil || !b.valid(p, receipt) || !stable() {
			return false
		}
		got, err := read()
		if err != nil || got != b || !stable() {
			return false
		}
		proposal = vethCleanupProposal{p, b}
		if c.recordProposal(ctx, proposal) != nil || !stable() {
			return false
		}
		got, err = read()
		return err == nil && got == b && stable()
	}) || proposal.Plan != p || !proposal.Birth.valid(p, receipt) {
		return none, ErrPending
	}
	if c.transfer != nil {
		offer, err := writeVethOVSTransfer(ctx, d, fence, proposal)
		if err != nil || ctx.Err() != nil || !stable() || d.f.Close() != nil {
			return none, ErrPending
		}
		// Keep the original marker descriptor and native ownership through
		// this continuation; release the catalog lock for the two workers.
		// Both journals and the physical containment remain on every exit.
		c.transfer(ctx, fence, offer)
		return none, ErrPending
	}
	return digest(struct {
		Scope    string
		Proposal vethCleanupProposal
	}{
		"fnos-lxc-veth-pending-cleanup-evidence/v1", proposal,
	}), ErrPending
}
