package lxcnic

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// The owner, not a manager client or operator child, is the long-lived
// process. These inputs must be assembled inside it. The platform still
// owes an exclusive native generation, independent guard and an atomic
// birth source. In particular, no adapter based on lookup after an ACK
// can implement exchange. Only the authenticated native channel is
// accepted by holdNativeVeth; the exchange function is for offline tests.
type vethOwnerWork struct {
	birth          *nativeVethBirth
	review         func(context.Context, vethCreateReview) (vethCreateConsent, error)
	witness        func(context.Context, vethCreateReview, [32]byte) (vethVacancyWitness, error)
	exchange       func(context.Context, vethVacant, []byte, takeVethBirth) (int, vethAnswer, vethHandoff, error)
	recordProposal func(context.Context, vethCleanupProposal) error
	offerOVS       func(context.Context, vethTransferOffer)
	contain        func(context.Context, vethCreateReview) error
}

type vethVacancyWitness struct {
	Review                      vethCreateReview
	Nonce                       [32]byte
	Vacant, Reserved, Contained bool
}

// The source owns both originals on EVERY path. Offer them synchronously
// from the single creation exchange, under the original exclusive guard.
// A successful offer acknowledges copies only, never link deletion or release of
// the guard. On rejection the source must itself maintain quarantine.
type vethBirthOffer struct {
	Hold       [32]byte
	Generation vethGeneration
	Devices    [2]*os.File
}

// The owner issues a fresh, private, one-use acknowledgment only AFTER
// copying both files. The exchange must return it inline: a goroutine
// racing to offer after exchange returns cannot fix a missing handoff.
// It conveys no authority outside this dispatch.
type vethHandoff [32]byte
type takeVethBirth func(vethBirthOffer) (vethHandoff, error)

type vethOwnerReads struct {
	before   func(nativeVethFiles, context.Context, vethCreatePlan) (uint32, error)
	device   func(*os.File, vethNode, vethExpected) bool
	detached func(nativeVethFiles, context.Context, vethCreatePlan) ([32]byte, error)
}

// A single process-lifetime slot. No caller can lose the retained files
// just by dropping a return value, canceling or exiting its controller.
// CAS admits a single writer; contenders never inspect the mutable round.
type vethVault struct{ active atomic.Pointer[vethCustody] }

type vethCustody struct {
	plan    vethCreatePlan
	files   nativeVethFiles
	receipt vethCreateReceipt
	lent    atomic.Bool
	sealed  atomic.Bool
}

var nativeVethVault vethVault

// Diagnostic for the original owner after final containment. This counts
// continuous file identities, NOT live links. Zero means unknown, never
// successful retirement. No paths, handles or release token are returned.
func (v *vethVault) retainedPins(hold [32]byte) int {
	k := v.active.Load()
	if k == nil || !k.sealed.Load() || k.receipt.Hold != hold || hold == [32]byte{} {
		return 0
	}
	if k.files.pinsIntact(true) {
		return 8
	}
	if k.files.pinsIntact(false) {
		return 6
	}
	return 0
}

func holdNativeVeth(ctx context.Context, catalog storage, p vethCreatePlan, src nativeVethFiles, w vethOwnerWork) ([32]byte, error) {
	if w.birth == nil || w.exchange != nil {
		return [32]byte{}, ErrLease
	}
	return nativeVethVault.run(ctx, catalog, p, src, w, vethOwnerReads{
		before: nativeVethFiles.beforeVethBirth,
		device: func(f *os.File, n vethNode, e vethExpected) bool {
			return vethHeld(f, os.ModeDir, 0x62656572) == n && e.inSysfs(f)
		},
		detached: nativeVethFiles.readVethBirth,
	})
}

func (v *vethVault) run(ctx context.Context, catalog storage, p vethCreatePlan, src nativeVethFiles, w vethOwnerWork, probes vethOwnerReads) ([32]byte, error) {
	var none [32]byte
	if ctx == nil || ctx.Err() != nil || !p.valid() || time.Until(p.Until) <= 0 || time.Until(p.Until) > 90*time.Second ||
		w.review == nil || w.witness == nil || (w.exchange == nil) == (w.birth == nil) || w.recordProposal == nil || w.contain == nil ||
		probes.before == nil || probes.device == nil || probes.detached == nil {
		return none, ErrInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, p.Until)
	defer cancel()
	k := &vethCustody{plan: p}
	if !v.active.CompareAndSwap(nil, k) {
		return none, ErrBusy
	}
	// Only a round with NO possible exchange may retire local copies.
	// After dispatch keep six, or eight if birth was captured, even if
	// the ACK is lost, the operator exits or the final check fails. This
	// is bounded quarantine, not a general-purpose close/reset API.
	defer func() {
		// Do not retain a controller closure or its capabilities in quarantine.
		k.files.current = nil
		if k.receipt.Hold == none {
			k.files.discardCopies()
			v.active.CompareAndSwap(k, nil)
		} else {
			k.sealed.Store(true)
		}
	}()
	var err error
	k.files, err = prepareVethPins(src, p)
	if err != nil || !k.current(ctx, false) {
		return none, ErrLease
	}
	c := vethCreator{
		review: w.review, recordProposal: w.recordProposal,
		contain: func(ctx context.Context, r vethCreateReview) error {
			// Never gate the containment signal itself on a successful birth.
			if w.contain(ctx, r) != nil || (k.receipt.Ack != none && !k.current(ctx, true)) {
				return ErrPending
			}
			return nil
		},
		vacant: func(ctx context.Context, review vethCreateReview) (vethVacant, error) {
			var nonce [32]byte
			if _, err := rand.Read(nonce[:]); err != nil || nonce == none || review.Plan != p || !k.current(ctx, false) {
				return vethVacant{}, ErrLease
			}
			port, err := probes.before(k.files, ctx, p)
			if err != nil || port == 0 || ctx.Err() != nil {
				return vethVacant{}, ErrLease
			}
			witness, err := w.witness(ctx, review, nonce)
			if err != nil || witness != (vethVacancyWitness{review, nonce, true, true, true}) || !k.current(ctx, false) {
				return vethVacant{}, ErrLease
			}
			var peer uint32
			if !vethControl(k.files.ends[1].namespace, func(fd uintptr) bool {
				peer = uint32(fd)
				return true
			}) {
				return vethVacant{}, ErrLease
			}
			return vethVacant{review, port, peer, true, true}, nil
		},
		exchange: func(ctx context.Context, vacancy vethVacant, b []byte) (int, vethAnswer, error) {
			return k.dispatch(ctx, vacancy, b, w, probes)
		},
		withBirth: func(ctx context.Context, f *vethCreateFence, r vethCreateReceipt, use func(readHeldVethBirth) bool) bool {
			return k.withBirth(ctx, f, r, probes.detached, use)
		},
	}
	if w.birth != nil {
		if v != &nativeVethVault {
			return none, ErrLease
		}
		session, err := w.birth.open(ctx, p)
		if err != nil {
			return none, err
		}
		defer session.channel.Close()
		c.armBirth = session.arm
		// Use only the copies inside this vault. The original descriptors
		// may already have been closed or reused by the provisioning code.
		w.exchange = func(ctx context.Context, v vethVacant, b []byte, take takeVethBirth) (int, vethAnswer, vethHandoff, error) {
			return session.exchange(ctx, k.files, v, b, take)
		}
	}
	if w.offerOVS != nil {
		c.transfer = func(ctx context.Context, f *vethCreateFence, offer vethTransferOffer) {
			k.offerOVS(ctx, catalog, f, offer, w.offerOVS)
		}
	}
	return c.run(ctx, catalog, p)
}

// The original marker descriptor stays open after yielding the directory
// lock. The broker cannot recover a usable Current function from the ledger;
// the callback becomes unusable before the owner seals the generation.
func (k *vethCustody) offerOVS(ctx context.Context, catalog storage, f *vethCreateFence, offer vethTransferOffer,
	consume func(context.Context, vethTransferOffer)) {
	// Only the independent watcher of an already armed, uncertain attempt
	// may finish withdrawal after caller cancellation. The caller still
	// supplies the context for starting the actual operator.
	life, stop := context.WithDeadline(context.WithoutCancel(ctx), offer.Until)
	var mu sync.Mutex
	defer func() {
		stop()
		// Drain the one read-side owner check before sealing the files.
		mu.Lock()
		mu.Unlock()
	}()
	offer.guarded = &custodyScope{life: life}
	offer.guarded.use = func(ctx context.Context, use func(context.Context, custodyRead) bool) bool {
		if ctx == nil || ctx.Err() != nil || life.Err() != nil || !mu.TryLock() {
			return false
		}
		defer mu.Unlock()
		check, cancel := context.WithDeadline(ctx, offer.Until)
		var reader sync.Mutex
		defer func() {
			cancel()
			reader.Lock()
			reader.Unlock()
		}()
		halt := context.AfterFunc(life, cancel)
		defer halt()
		read := func() (vethOVSState, bool) {
			if !reader.TryLock() {
				return vethOVSState{}, false
			}
			defer reader.Unlock()
			if check.Err() != nil || life.Err() != nil || k.sealed.Load() || k.files.bound != offer.Generation || !k.current(check, true) {
				return vethOVSState{}, false
			}
			state, err := readVethOVSTransfer(catalog, offer.Ref)
			seal := state.Seal
			pinned, e := f.file.Stat()
			named, ne := os.Lstat(filepath.Join(catalog.dir, vethCreatePendingName))
			return state, err == nil && e == nil && ne == nil && seal.Receipt == k.receipt &&
				switchIdentity(pinned) == seal.Marker && switchIdentity(named) == seal.Marker &&
				k.current(check, true) && life.Err() == nil && check.Err() == nil
		}
		_, ok := read()
		return ok && (use == nil || use(check, read)) && life.Err() == nil && check.Err() == nil
	}
	offer.Current = func(ctx context.Context) bool { return offer.guarded.use(ctx, nil) }
	if ctx.Err() == nil && offer.Current(ctx) {
		consume(ctx, offer)
	}
}

// Lend only duplicates from custody, never reopen the original objects by
// name. The one borrower runs under the original locked marker. It can
// consume detached observations but cannot retain usable descriptors after
// return, alter the owner's files, renew custody, or switch the network.
func (k *vethCustody) withBirth(ctx context.Context, f *vethCreateFence, r vethCreateReceipt,
	probe func(nativeVethFiles, context.Context, vethCreatePlan) ([32]byte, error),
	use func(readHeldVethBirth) bool) bool {
	var none [32]byte
	if ctx == nil || ctx.Err() != nil || time.Until(k.plan.Until) <= 0 || k.lent.Load() || k.sealed.Load() ||
		f == nil || f.file == nil || f.stable == nil || r != k.receipt || r.Hold == none || r.Ack == none ||
		f.digest != r.Hold || probe == nil || use == nil || !k.current(ctx, true) || !f.stable() {
		return false
	}
	// Never issue another lease even if duplication or verification fails.
	if !k.lent.CompareAndSwap(false, true) {
		return false
	}
	pins, err := copyVethFiles(k.files, true)
	if err != nil {
		return false
	}
	scope, cancel := context.WithDeadline(ctx, k.plan.Until)
	var mu sync.Mutex
	defer func() {
		cancel()
		mu.Lock()
		defer mu.Unlock()
		pins.discardCopies()
	}()
	current := pins.current
	pins.current = func(c context.Context) (vethOwner, error) {
		if c == nil || scope.Err() != nil || c.Err() != nil {
			return vethOwner{}, ErrPending
		}
		owner, err := current(c)
		if err != nil || scope.Err() != nil || c.Err() != nil {
			return vethOwner{}, ErrPending
		}
		return owner, nil
	}
	held := func(c context.Context) bool {
		return c.Err() == nil && k.current(c, true) && pins.pinsIntact(true) && f.stable() && c.Err() == nil
	}
	const readLimit = 3 // birth, confirm before archiving, confirm after
	var attempted, verified int
	ok := use(func() (vethBirth, error) {
		// The copied route descriptors share their original receive queues.
		// They cannot service two readers, including a nested call.
		if !mu.TryLock() {
			return vethBirth{}, ErrPending
		}
		defer mu.Unlock()
		if attempted == readLimit || !held(scope) {
			return vethBirth{}, ErrPending
		}
		attempted++
		evidence, err := probe(pins, scope, k.plan)
		if err != nil || evidence == none || !held(scope) {
			return vethBirth{}, ErrPending
		}
		verified++
		return vethBirth{r, pins.bound, k.plan.PeerIDs, evidence}, nil
	})
	// A reader stashed by the consumer cannot do more I/O after returning.
	// Containment and the last original-fence check use the parent context.
	cancel()
	mu.Lock()
	defer mu.Unlock()
	return ok && verified == readLimit && time.Until(k.plan.Until) > 0 && held(ctx)
}

func (k *vethCustody) current(ctx context.Context, born bool) bool {
	if ctx.Err() != nil || k.files.current == nil || !k.files.pinsIntact(born) {
		return false
	}
	o, err := k.files.current(ctx)
	return err == nil && o == k.plan.Owner && ctx.Err() == nil && k.files.pinsIntact(born)
}

func (k *vethCustody) dispatch(ctx context.Context, v vethVacant, wire []byte, w vethOwnerWork, probes vethOwnerReads) (int, vethAnswer, error) {
	var none [32]byte
	h := digest(vethCreateHold{vethCreateSchema, v.Review, sha256.Sum256(wire)})
	// The second vacancy call already checked the exclusive owner. Do
	// not make another external call between the final fence and the send.
	if h == none || k.receipt != (vethCreateReceipt{}) || v.Review.Plan != k.plan ||
		!k.files.pinsIntact(false) || ctx.Err() != nil {
		return 0, vethAnswer{}, ErrPending
	}
	// Seal the one-shot handoff even on panic. A delayed callback cannot
	// attach two late descriptors to an ACK or change a completed round.
	var mu sync.Mutex
	var closed, offered bool
	var issued vethHandoff
	offer := func(in vethBirthOffer) (vethHandoff, error) {
		mu.Lock()
		defer mu.Unlock()
		if closed {
			return vethHandoff{}, ErrPending
		}
		if offered {
			issued = vethHandoff{}
			return vethHandoff{}, ErrPending
		}
		offered = true
		if ctx.Err() != nil || in.Hold != h || !k.capture(in, probes) || !k.current(ctx, true) {
			return vethHandoff{}, ErrPending
		}
		var handoff vethHandoff
		if _, err := rand.Read(handoff[:]); err != nil || handoff == (vethHandoff{}) || ctx.Err() != nil {
			return vethHandoff{}, ErrPending
		}
		issued = handoff
		return handoff, nil
	}
	// From here onward not even a panic or timeout may release the pins.
	k.receipt.Hold = h
	n, a, echoed, err := func() (int, vethAnswer, vethHandoff, error) {
		defer func() {
			mu.Lock()
			closed = true
			mu.Unlock()
		}()
		return w.exchange(ctx, v, wire, offer)
	}()
	if err != nil || ctx.Err() != nil || issued == (vethHandoff{}) || echoed != issued || n != len(wire) ||
		h != digest(vethCreateHold{vethCreateSchema, v.Review, sha256.Sum256(wire)}) || !vethCreateAck(a, wire, v.HostPort) {
		return 0, vethAnswer{}, ErrPending
	}
	k.receipt.Ack = sha256.Sum256(a.raw)
	return n, a, nil
}

func (k *vethCustody) capture(in vethBirthOffer, probes vethOwnerReads) bool {
	g := in.Generation
	pre := g
	for i := range pre.Ends {
		pre.Ends[i].Device = vethNode{}
	}
	if pre != k.files.bound || !g.valid(k.plan.Owner.Target, k.plan.Owner.Epoch) || !k.files.pinsIntact(false) {
		return false
	}
	// Stage only the two new duplicates. The six earlier pins remain in
	// the vault throughout. A partial offer never changes the bound set.
	candidate := k.files
	candidate.bound = g
	for i, src := range in.Devices {
		want := g.Ends[i].Device
		pin := copyVethPin(src, want)
		if pin == nil {
			return false
		}
		defer func() {
			if k.files.ends[i].device != pin {
				_ = pin.Close()
			}
		}()
		if !probes.device(pin, want, g.Owner.Target.Link.vethEnds()[i]) {
			return false
		}
		candidate.ends[i].device = pin
	}
	if !candidate.pinsIntact(true) {
		return false
	}
	k.files = candidate
	return true
}
