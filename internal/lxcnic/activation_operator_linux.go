package lxcnic

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// Package-private process boundary for one isolated cycle. No deployed
// program provides the two independent approvals or either set of adapters.
// The only non-test scope is the fixed root catalog. No path or identity
// is negotiated over the private pipes.
type operatorScope struct{ catalog storage }

func rootOperatorScope() operatorScope {
	return operatorScope{storage{dir: filepath.Join("/var/lib", DirectoryName)}}
}

// Re-exec pins the image even if its pathname changes. The controller must
// still be the direct child of the same program, not an independently
// launched process that happens to have descriptors 3 and 4.
func (s operatorScope) local(parent int) bool {
	uid := s.catalog.owner
	exe, err := os.Stat("/proc/self/exe")
	if err != nil || !exe.Mode().IsRegular() || exe.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) != 0 ||
		exe.Sys().(*syscall.Stat_t).Uid != uid || os.Getuid() != int(uid) || os.Geteuid() != int(uid) ||
		os.Getgid() != os.Getegid() || (uid == 0 && os.Getgid() != 0) {
		return false
	}
	if parent == 0 {
		return true
	}
	other, err := os.Stat("/proc/" + strconv.Itoa(parent) + "/exe")
	return err == nil && parent > 1 && os.Getppid() == parent && os.SameFile(exe, other)
}

type operatorStart struct {
	Target        cycleTarget
	Parent, Child int
	// Optional digest only. The child must independently authenticate the same
	// assignment, never trust its parent to supply an owner or an adapter.
	Round [32]byte `json:",omitzero"`
}

type operatorPin struct {
	Bound guardedRows
	Raw   []byte
}

type operatorWithdrawal struct {
	Bound   guardedRows
	Request withdrawalProposal
}

// The independent decision is never sent to the child. A review of the
// stored profile, or even this round's controller consent, cannot replace it.
type operatorReview struct {
	Review           cycleReview
	Child            int
	Epoch, Challenge [32]byte
}

type operatorInputs struct {
	supervisorInputs
	round   [32]byte
	review  func(context.Context, cycleReview) (cycleConsent, error)
	approve func(context.Context, operatorReview) (cycleConsent, error)
	bind    func(context.Context, rollbackWatch) error
}

// Never a success code, restart hint or authorization to keep a port.
type operatorEvidence struct{ Ordinary, AfterLoss [32]byte }

func (o operatorInputs) authorize(ctx context.Context, r cycleReview, pid int) (cycleConsent, error) {
	var nonce [32]byte
	if r.Target != o.target || r.Challenge == nonce || r.Challenge == o.epoch || ctx.Err() != nil {
		return cycleConsent{}, ErrReview
	}
	consent, err := o.review(ctx, r)
	if err != nil || ctx.Err() != nil || consent != (cycleConsent{Consent{r.Challenge, true, true, true, true}, true}) {
		return cycleConsent{}, ErrReview
	}
	if _, err = rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return cycleConsent{}, ErrReview
	}
	review := operatorReview{r, pid, o.epoch, nonce}
	review.Challenge = digest(struct {
		Scope   string
		Request operatorReview
	}{"fnos-lxc-isolated-supervisor-approval/v1", review})
	got, err := o.approve(ctx, review)
	if err != nil || ctx.Err() != nil || review.Challenge == r.Challenge || review.Challenge == [32]byte{} ||
		got != (cycleConsent{Consent{review.Challenge, true, true, true, true}, true}) {
		return cycleConsent{}, ErrReview
	}
	return consent, nil
}

// The original directory, not just its spelling, must survive review. No
// locks are held across either question. A prior vault cannot be reset.
type operatorSnapshot struct{ catalog, vault os.FileInfo }

func (s operatorScope) snapshot(r Receipt, expected *record) (operatorSnapshot, error) {
	var none operatorSnapshot
	d, err := s.catalog.lock()
	if err != nil {
		return none, err
	}
	defer d.close()
	st, err := d.f.Stat()
	saved, readErr := d.read(r.ID)
	if err != nil || readErr != nil || saved.receipt() != r || (expected != nil && saved != *expected) ||
		!saved.Profile.valid() || !sameProfile(d, st, saved) {
		return none, ErrChanged
	}
	vault, err := (supervisorInputs{catalog: s.catalog}).privateVault().lock()
	if err != nil {
		return none, err
	}
	defer vault.close()
	v, err := vault.f.Stat()
	if err != nil || len(vault.records) != 0 || os.SameFile(st, v) || !vault.pinned() || !vault.sameActivationCatalog() {
		return none, ErrPrivate
	}
	if !d.sameActivationCatalog() || !sameProfile(d, st, saved) {
		return none, ErrChanged
	}
	return operatorSnapshot{st, v}, nil
}

func (o operatorInputs) ready() (operatorSnapshot, error) {
	i := o.target.Intent
	return (operatorScope{o.catalog}).snapshot(i.Approved, &i.Saved)
}

func (scope operatorScope) supervise(ctx context.Context, o operatorInputs) (operatorEvidence, error) {
	var none operatorEvidence
	var zero [32]byte
	if ctx == nil || !scope.local(0) || o.catalog != scope.catalog || !o.target.valid() || o.epoch == zero ||
		o.approval != (cycleConsent{}) || o.review == nil || o.approve == nil || o.bind == nil ||
		o.witness == nil || o.isolate == nil || o.read == nil || o.remove == nil {
		return none, ErrReview
	}
	if err := ctx.Err(); err != nil {
		return none, err
	}
	before, err := o.ready()
	if err != nil {
		return none, err
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	// Never use caller cancellation to kill an armed child. Its independent
	// 15-second watch expires first, even after a full 90-second review.
	child, stop := context.WithTimeout(context.Background(), 110*time.Second)
	defer stop()
	var pin *int
	held := -1
	if o.catalog.transfer != nil && o.catalog.owner == 0 && nativeTrust != "" {
		pin = &held
	}
	cmd, pipe, err := startController(child, o.catalog, pin)
	if err != nil {
		return none, err
	}
	if held >= 0 {
		defer syscall.Close(held)
	}
	var g *cycleSupervisor
	defer func() {
		pipe.close()
		if g == nil {
			// A refused watch must still let the child signal containment
			// and release its local owner. It cannot have inserted a port.
			grace := time.AfterFunc(3*time.Second, stop)
			_ = cmd.Wait()
			grace.Stop()
		}
	}()
	pid := cmd.Process.Pid
	if pin != nil {
		current, ok := nativeChildID(int32(os.Getpid()))
		if held < 3 || !ok || current != int32(pid) || !nativePipes(int32(os.Getpid()), current) {
			return none, ErrReview
		}
	}
	if sendOperator(ctx, pipe, "begin", operatorStart{o.target, os.Getpid(), pid, o.round}) != nil {
		return none, ErrReview
	}
	r, err := receiveOperator[cycleReview](ctx, pipe, "review")
	if err != nil {
		return none, ErrReview
	}
	o.approval, err = o.authorize(ctx, r, pid)
	if err != nil {
		return none, ErrReview
	}
	next, err := o.ready()
	if err != nil || switchIdentity(before.catalog) != switchIdentity(next.catalog) ||
		switchIdentity(before.vault) != switchIdentity(next.vault) {
		return none, ErrChanged
	}
	if sendOperator(ctx, pipe, "consent", o.approval) != nil {
		return none, ErrPending
	}
	p, err := receiveOperator[rollbackPlan](ctx, pipe, "arm")
	if err != nil {
		return none, ErrPending
	}
	// Independent owner and before-image, not assertions from the child.
	arm, finish := context.WithTimeout(ctx, 5*time.Second)
	defer finish()
	if !(isolatedCycle{witness: o.witness}).witnessed(arm, o.target, o.epoch, zero) {
		return none, ErrPending
	}
	if _, err = o.read.observe(arm, o.target.Intent, cutBefore, ownedRows{}); err != nil {
		return none, ErrPending
	}
	g, err = o.armChild(cmd, p)
	if err != nil {
		return none, ErrPending
	}
	// From here only g owns Wait. A lost response is not child death.
	var ordinary [32]byte
	vault, statErr := g.d.f.Stat()
	if statErr == nil && os.SameFile(before.vault, vault) && os.SameFile(before.catalog, g.original) &&
		o.bind(arm, g.watch) == nil && g.witnessed(arm) && g.canHandoff() && sendOperator(arm, pipe, "watch", g.watch) == nil {
		recovery, done := context.WithDeadline(context.Background(), p.Until)
		ordinary = supervisedWithdrawal(recovery, pipe, g)
		done()
	}
	pipe.close()
	loss := <-g.done
	stop()
	<-g.reaped
	if !g.retained || cmd.ProcessState == nil || cmd.ProcessState.Pid() != pid {
		return none, ErrPending
	}
	if loss != zero && !cmd.ProcessState.Success() {
		return operatorEvidence{AfterLoss: loss}, ErrPending
	}
	if ordinary == zero || !cmd.ProcessState.Success() ||
		!g.retainedReceipt() || ctx.Err() != nil || time.Until(p.Until) <= 0 {
		return none, ErrPending
	}
	return operatorEvidence{Ordinary: ordinary}, ErrPending
}

// Reopen under the original catalog lock after the child has dropped
// it. A surviving intent without the exact receipt is not a handoff.
func (g *cycleSupervisor) retainedReceipt() bool {
	p := g.watch.Plan
	stray, hold, err := g.catalog.lockWithReport(func(d *lockedDir) [32]byte {
		d.insertDigest = g.receipt.Digest
		final, e := d.f.Stat()
		if e == nil && os.SameFile(final, g.original) && d.inserted && sameCycleHold(d, final, p.Hold) {
			return p.Hold.Digest
		}
		return [32]byte{}
	})
	if stray != nil {
		stray.close()
	}
	return err == ErrPending && hold == p.Hold.Digest
}

func supervisedWithdrawal(ctx context.Context, pipe operatorPipe, g *cycleSupervisor) [32]byte {
	var none [32]byte
	receipt, err := receiveOperator[operatorPin](ctx, pipe, "pin")
	if err != nil {
		return none
	}
	b, err := g.pin(ctx, receipt.Bound, string(receipt.Raw))
	if err != nil || sendOperator(ctx, pipe, "pinned", b) != nil {
		return none
	}
	w, err := receiveOperator[operatorWithdrawal](ctx, pipe, "withdraw")
	if err != nil || w.Bound != b {
		return none
	}
	raw, err := g.ordinary(ctx, b, w.Request)
	if err != nil {
		return none
	}
	// Require our own cut in addition to the controller's readback. The
	// controller is still waiting for the exact withdrawal response.
	restored, err := g.read.observeReady(ctx, g.target.Intent, cutRemoved, b.Rows, func(ctx context.Context) bool {
		if g.closed.Load() || !g.witnessed(ctx) || !g.mu.TryLock() {
			return false
		}
		defer g.mu.Unlock()
		return !g.closed.Load() && g.intact()
	})
	inserted := w.Request.Current
	g.mu.Lock()
	intact := !g.closed.Load() && g.intact()
	g.mu.Unlock()
	if err != nil || !intact || !uniqueOVSIDs(inserted.Current.Versions[0], inserted.Current.Versions[1],
		inserted.PortVersion, inserted.IntfVersion, restored.Current.Versions[0], restored.Current.Versions[1]) ||
		!g.witnessed(ctx) || sendOperator(ctx, pipe, "reply", raw) != nil {
		return none
	}
	proof, err := receiveOperator[[32]byte](ctx, pipe, "pending")
	if err != nil || proof == none || proof != isolatedRemovalDigest(b, w.Request.Current, restored) {
		return none
	}
	return proof
}
