package lxcnic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// Only for the isolated process exercise. The supervisor must be the sole
// owner of both the direct child and the remove adapter. No command, PID,
// directory, approval or endpoint is accepted from the network. No adapter
// in the running application can submit a mutation.
type supervisorInputs struct {
	target   cycleTarget
	approval cycleConsent
	epoch    [32]byte
	catalog  storage
	read     cycleReader
	witness  func(context.Context, [32]byte) (cycleWitness, error)
	remove   cycleWriter
	isolate  func(context.Context, rollbackPlan) error
}

// A prior observation, even after the supervisor has died, cannot be
// bypassed by asking for a different vault. No code creates or empties it.
func (s supervisorInputs) privateVault() storage {
	return storage{dir: filepath.Join(filepath.Dir(s.catalog.dir), ".fnos-lxc-supervision"), owner: s.catalog.owner}
}

type supervisorArm struct {
	Schema string
	PID    int
	Watch  [32]byte
}

// Remember the actual synced inode and change time, not merely canonical
// bytes. Capture inside createJSON's verification, while its original FD is
// still open. createJSON also checks that same inode after the callback.
type supervisorJournal struct {
	name string
	pin  switchFile
}

func (j *supervisorJournal) create(d *lockedDir, name string, value any, verify func() bool) error {
	if j.name != "" {
		return ErrPending
	}
	return d.createJSON(name, value, func() bool {
		st, err := os.Lstat(filepath.Join(d.dir, name))
		if err != nil {
			return false
		}
		*j = supervisorJournal{name, switchIdentity(st)}
		return verify()
	})
}

func (j supervisorJournal) read(d *lockedDir, out any) bool {
	current := func() bool {
		st, err := os.Lstat(filepath.Join(d.dir, j.name))
		return err == nil && switchIdentity(st) == j.pin
	}
	return j.name != "" && d.pinned() && current() && d.readJSON(j.name, out) == nil && current() && d.pinned()
}

type cycleSupervisor struct {
	supervisorInputs
	watch    rollbackWatch
	arm      supervisorArm
	d        *lockedDir
	original os.FileInfo
	done     chan [32]byte
	reaped   chan struct{}
	fence    [32]byte

	armFile, receiptFile, fenceFile supervisorJournal
	retained                        bool // written before done is sent; read only after receiving it

	closed               atomic.Bool
	mu                   sync.Mutex
	pinned, spent, ended bool
	bound                guardedRows
	receipt              insertEnvelope
}

// arm is called only after independent review and lease acquisition. The
// private vault must be a fresh directory distinct from the NIC catalog.
// Once armed, this supervisor owns Wait, including on a timeout. No restart
// can reuse a previous vault or infer a withdrawal from a name.
func (s supervisorInputs) armChild(cmd *exec.Cmd, p rollbackPlan) (*cycleSupervisor, error) {
	zero := [32]byte{}
	hold, err := sealActivation(s.target.Intent)
	if err != nil || !s.target.valid() || p.Hold != hold || p.Link != s.target.Link ||
		p.Epoch != s.epoch || s.epoch == zero || p.Approval == zero || p.Approval == p.Epoch ||
		s.approval != (cycleConsent{Consent{p.Approval, true, true, true, true}, true}) ||
		cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 || cmd.ProcessState != nil ||
		s.isolate == nil || s.read == nil || s.remove == nil || s.witness == nil ||
		p.Until != p.Until.UTC() || time.Until(p.Until) > 15*time.Second || time.Until(p.Until) <= 0 {
		return nil, ErrReview
	}
	dir, err := os.Lstat(s.catalog.dir)
	if err != nil || !filepath.IsAbs(s.catalog.dir) || s.catalog.dir != filepath.Clean(s.catalog.dir) || !dir.IsDir() || dir.Mode().Perm() != 0700 {
		return nil, ErrPrivate
	}
	d, err := s.privateVault().lock()
	if err != nil {
		return nil, ErrPrivate
	}
	wd, err := d.f.Stat()
	w := rollbackWatch{Plan: p}
	_, rerr := rand.Read(w.ID[:])
	if err != nil || os.SameFile(dir, wd) || len(d.records) != 0 || rerr != nil ||
		w.ID == zero || w.ID == p.Epoch || w.ID == p.Approval {
		d.close()
		return nil, ErrPrivate
	}
	g := &cycleSupervisor{supervisorInputs: s, watch: w, d: d, original: dir, done: make(chan [32]byte, 1), reaped: make(chan struct{}),
		arm: supervisorArm{"fnos-lxc-ovs-supervision/v1", cmd.Process.Pid, digest(w)}}
	if g.armFile.create(d, ".armed", g.arm, g.armed) != nil || time.Until(p.Until) <= 0 {
		d.close()
		return nil, ErrPending
	}
	go g.await(cmd)
	return g, nil
}

func (g *cycleSupervisor) armed() bool {
	var a supervisorArm
	return g.armFile.read(g.d, &a) && a == g.arm && a.Watch == digest(g.watch)
}

// The independent bind and witness calls can outlive a changed journal.
// Recheck before handing a watch to the controller, not just at receipt time.
func (g *cycleSupervisor) canHandoff() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.closed.Load() && !g.ended && !g.spent && !g.pinned && g.armed()
}

func (g *cycleSupervisor) intact() bool {
	if g.fence != [32]byte{} {
		var got [32]byte
		if !g.fenceFile.read(g.d, &got) || got != g.fence {
			return false
		}
	}
	var e insertEnvelope
	return g.armed() && g.receiptFile.read(g.d, &e) &&
		e.Digest == g.receipt.Digest && e.Digest == digest(e.Record) &&
		bytes.Equal(e.Record.Reply, g.receipt.Record.Reply)
}

// The independent copy is written and re-read before acknowledging the
// controller. A duplicate or failed submission can never grant a retry.
func (g *cycleSupervisor) pin(ctx context.Context, b guardedRows, raw string) (guardedRows, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var none guardedRows
	if g.closed.Load() || g.pinned || g.spent || g.ended || ctx == nil || ctx.Err() != nil || !g.armed() ||
		b.Watch != g.watch || len(raw) > maxActivationReply || b.ReplySHA256 != sha256.Sum256([]byte(raw)) {
		g.spent = true
		return none, ErrPending
	}
	g.pinned = true
	tx, err := g.target.Intent.attach()
	rows, decodeErr := tx.result([]byte(raw))
	if err != nil || decodeErr != nil || rows != b.Rows || time.Until(g.watch.Plan.Until) <= 0 {
		g.spent = true
		return none, ErrPending
	}
	r := insertRecord{insertSchema, g.watch.Plan.Hold.Digest, g.arm.Watch, rows, []byte(raw)}
	g.receipt = insertEnvelope{r, digest(r)}
	if g.receiptFile.create(g.d, activationInsertName, g.receipt, g.intact) != nil || ctx.Err() != nil || time.Until(g.watch.Plan.Until) <= 0 {
		g.spent = true
		return none, ErrPending
	}
	g.bound = b
	return b, nil
}

// The normal and controller-loss paths share a single write-ahead fence.
// An uncertain response, an interrupted send or an earlier claim permanently
// forbids a second call, even if an observation still shows the two rows.
func (g *cycleSupervisor) dispatch(ctx context.Context, b guardedRows, request withdrawalProposal, stable func() bool) ([]byte, removalPin, error) {
	var empty removalPin
	if g.spent || !g.pinned || b != g.bound || ctx == nil || ctx.Err() != nil || !g.intact() {
		g.spent = true
		return nil, empty, ErrPending
	}
	g.spent = true
	deadline, cancel := context.WithDeadline(ctx, g.watch.Plan.Until)
	defer cancel()
	i := g.target.Intent
	// During ordinary withdrawal the controller already saw a ready cut.
	// Do not mask a regression. On controller loss ours may be the first read.
	var current removalPin
	var err error
	if g.ended {
		current, err = g.read.observeReady(deadline, i, cutInserted, b.Rows, func(ctx context.Context) bool {
			return stable() && g.intact() && g.witnessed(ctx) && g.intact() && stable()
		})
	} else {
		current, err = g.read.observe(deadline, i, cutInserted, b.Rows)
	}
	if err != nil {
		return nil, empty, ErrPending
	}
	tx, err := i.rollback(current)
	proposal := withdrawalProposal{current, sha256.Sum256(tx.request)}
	if err != nil || (!g.ended && request != proposal) {
		return nil, empty, ErrPending
	}
	g.fence = withdrawalFence(b, proposal.Request)
	if g.fence == [32]byte{} || g.fenceFile.create(g.d, ".withdrawal-attempted", g.fence, g.intact) != nil ||
		!g.witnessed(deadline) || !g.intact() || !stable() || deadline.Err() != nil {
		return nil, empty, ErrPending
	}
	order := switchOrder{g.watch, current, b.ReplySHA256, g.fence}
	raw, err := g.remove.attempt(deadline, order, func(ctx context.Context) bool {
		return g.witnessed(ctx) && g.intact() && stable()
	})
	if err != nil || deadline.Err() != nil {
		return nil, empty, ErrPending
	}
	if _, err = tx.result(raw); err != nil {
		return nil, empty, ErrPending
	}
	return raw, current, nil
}

func (g *cycleSupervisor) witnessed(ctx context.Context) bool {
	return (isolatedCycle{witness: g.witness}).witnessed(ctx, g.target, g.epoch, g.watch.ID)
}

// During ordinary removal the controller itself holds and verifies the NIC
// catalog under lock. Its request must match a fresh supervisor projection.
func (g *cycleSupervisor) ordinary(ctx context.Context, b guardedRows, req withdrawalProposal) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed.Load() || g.ended {
		return nil, ErrPending
	}
	raw, _, err := g.dispatch(ctx, b, req, func() bool { return !g.closed.Load() })
	return raw, err
}

// Do not turn EOF, timeouts, PID probes or a clean exit into permission to
// remove rows. Wait on the original direct child; maintain containment even
// when there is insufficient evidence for a single withdrawal.
func (g *cycleSupervisor) await(cmd *exec.Cmd) {
	ctx, cancel := context.WithDeadline(context.Background(), g.watch.Plan.Until)
	defer cancel()
	exit := make(chan error, 1)
	go func() { err := cmd.Wait(); close(g.reaped); exit <- err }()
	var abnormal bool
	select {
	case err := <-exit:
		e, ok := err.(*exec.ExitError)
		abnormal = ok && e.ProcessState != nil && e.ProcessState == cmd.ProcessState && e.Pid() == g.arm.PID && !e.Success()
	case <-ctx.Done():
	}
	g.closed.Store(true)
	contain, stop := context.WithTimeout(context.Background(), time.Second)
	err := g.isolate(contain, g.watch.Plan)
	safe := err == nil && contain.Err() == nil
	stop()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ended = true
	var proof [32]byte
	if safe && abnormal && !g.spent && g.pinned && ctx.Err() == nil {
		var stray *lockedDir
		catalog := g.catalog
		if catalog.transfer != nil {
			// The original direct child really exited and the watch is
			// still armed. Only this single withdrawal may use a fresh
			// containment context, never an insertion or a retry.
			catalog.transfer = catalog.transfer.onRecovery(ctx)
		}
		stray, proof, err = catalog.lockWithReport(func(d *lockedDir) [32]byte {
			return g.afterLoss(ctx, d)
		})
		if err != ErrPending {
			proof = [32]byte{}
		}
		if stray != nil {
			stray.close()
		}
	}
	// Even an ordinary withdrawal has an interval between the SELECT and
	// the child's exit/containment. Both paths must still have the exact
	// independent arm, insert receipt and single-use fence at closeout.
	intact := safe && g.pinned && g.spent && g.fence != [32]byte{} && g.intact()
	g.retained = g.d.f.Close() == nil && intact
	if !g.retained {
		proof = [32]byte{}
	}
	g.done <- proof
	close(g.done)
}

// Called with the recovered catalog lock. A supervisor pin without the
// matching controller sidecar is not a completed handoff. Neither journal
// is cleared. A digest describes an isolated exercise, never admission.
func (g *cycleSupervisor) afterLoss(ctx context.Context, d *lockedDir) [32]byte {
	var none [32]byte
	dir, err := d.f.Stat()
	if err != nil || !os.SameFile(dir, g.original) || !d.inserted {
		return none
	}
	d.insertDigest = g.receipt.Digest
	stable := func() bool { return sameCycleHold(d, dir, g.watch.Plan.Hold) }
	if !stable() || !g.witnessed(ctx) {
		return none
	}
	_, before, err := g.dispatch(ctx, g.bound, withdrawalProposal{}, stable)
	if err != nil {
		return none
	}
	after, err := g.read.observeReady(ctx, g.target.Intent, cutRemoved, g.bound.Rows, func(ctx context.Context) bool {
		return stable() && g.intact() && g.witnessed(ctx) && g.intact() && stable()
	})
	if err != nil || !uniqueOVSIDs(before.Current.Versions[0], before.Current.Versions[1], before.PortVersion, before.IntfVersion, after.Current.Versions[0], after.Current.Versions[1]) ||
		!g.witnessed(ctx) || !stable() || !g.intact() || ctx.Err() != nil {
		return none
	}
	return digest(struct {
		Scope         string
		Bound         guardedRows
		Before, After removalPin
	}{"fnos-lxc-isolated-child-loss/v1", g.bound, before, after})
}
