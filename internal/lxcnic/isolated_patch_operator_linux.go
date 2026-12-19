package lxcnic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"syscall"
	"time"
)

// PatchController is a private launch discriminator, not an authority.
// The child must independently verify its real parent, both pipes, root
// enrollment, pending record and the entire before-image.
const PatchController = "--fnos-lxc-isolated-patch-child-v1"

var ErrPatchRemoved = errors.New("撤回事务已读回，但未完整核实测试端口生效及操作进程")

type patchRound struct {
	Anchor        patchAnchor
	Before        patchState
	Nonce         [16]byte
	Parent, Child int
	Until         time.Time
}

func (r patchRound) first() patchCut {
	return patchCut{Enrollment: r.Anchor.Enrollment, Nonce: r.Nonce}
}

func (r patchRound) valid() bool {
	return r.Parent > 1 && r.Child > 1 && r.Parent != r.Child && r.Nonce != [16]byte{} &&
		r.Anchor.Endpoint.valid() && r.Before.Applied && r.first().stateValid(r.Before) &&
		r.Until == r.Until.UTC() && time.Until(r.Until) > 0 && time.Until(r.Until) <= 20*time.Second
}

func patchSave(ctx context.Context, d *lockedDir, name string, value any) error {
	b, e := json.Marshal(value)
	if e != nil {
		return ErrPending
	}
	return d.nativeWrite(ctx, name, b, operatorFrameLimit)
}

func patchPin(d *lockedDir, name string, value any) switchFile {
	raw, pin, err := d.nativeRead(name, operatorFrameLimit)
	b, e := json.Marshal(value)
	if err != nil || e != nil || !bytes.Equal(b, raw) {
		return switchFile{}
	}
	return pin
}

type patchStart struct {
	Round  patchRound
	Intent switchFile
}

func (r patchRound) current(d *lockedDir, pin switchFile) bool {
	return r.valid() && pin.Inode != 0 && r.Anchor.matches(d) && patchPin(d, "intent.v1", r) == pin
}

func (r patchRound) child(d *lockedDir, intent switchFile) bool {
	if os.Getppid() != r.Parent || os.Getpid() != r.Child || !rootOperatorScope().local(r.Parent) || !r.current(d, intent) {
		return false
	}
	got, ok := nativeChildID(int32(r.Parent))
	return ok && got == int32(r.Child) && nativePipes(int32(r.Parent), got)
}

// A separate process can submit ONLY the paired insert. It leaves a
// durable one-shot attempt first and the exact validated ACK afterward.
// A lost handshake, controller exit or stale authorization never grants
// another attempt. No use of argv, environment or inherited OVS sockets.
func RunPatchController(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || len(os.Environ()) != 0 || !rootOperatorScope().local(os.Getppid()) {
		return ErrPrivate
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	c, err := pinLocalManagement(ctx)
	if err != nil {
		return err
	}
	defer c.close()
	pipe, err := inheritedControllerPipe(0)
	if err != nil {
		return err
	}
	defer pipe.close()
	start, err := receiveOperator[patchStart](ctx, pipe, "patch")
	r := start.Round
	if err != nil || !r.valid() || nativeDirectory(patchDir, true) != r.Anchor.Directory {
		return ErrPrivate
	}
	f, err := os.OpenFile(patchDir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return ErrPrivate
	}
	d := &lockedDir{storage: storage{dir: patchDir}, f: f}
	defer d.close()
	if !r.child(d, start.Intent) || syscall.Flock(d.fd(), syscall.LOCK_EX|syscall.LOCK_NB) != syscall.EWOULDBLOCK {
		return ErrReview
	}
	check := func(ctx context.Context) bool {
		return c.current(ctx) && r.child(d, start.Intent) && time.Until(r.Until) > 8*time.Second
	}
	ch := patchChannel{openLocalSwitch, check}
	p := r.first()
	s, _, err := ch.read(ctx, p, r.Anchor.Endpoint)
	if err != nil || s != r.Before {
		return ErrChanged
	}
	tx, err := p.mutation(s)
	if err != nil || !check(ctx) {
		return ErrReview
	}
	hash := sha256.Sum256(tx.request)
	if patchSave(ctx, d, "insert-attempt.v1", hash) != nil {
		return ErrPending
	}
	attempt := patchPin(d, "insert-attempt.v1", hash)
	ch.check = func(call context.Context) bool {
		return ctx.Err() == nil && check(call) && attempt.Inode != 0 && patchPin(d, "insert-attempt.v1", hash) == attempt
	}
	// A local interrupt blocks any not-yet-sent request, but must not
	// discard the only response from an already-submitted transaction.
	until, _ := ctx.Deadline()
	drain, done := context.WithDeadline(context.Background(), until)
	defer done()
	raw, _, err := ch.exchange(drain, p, r.Anchor.Endpoint, "", &s)
	if err != nil {
		return ErrPending
	}
	// Do not discard a valid response merely because the initial reviewer
	// was interrupted. Its supervisor independently checks it once more.
	if _, err = p.advance(s, raw); err != nil {
		return ErrPending
	}
	return d.nativeWrite(drain, "insert-receipt.v1", raw, maxActivationReply)
}

type patchFence struct {
	Round, Receipt, Request [32]byte
	Added                   patchIDs
	Observed                patchState
}

type patchReadback struct {
	Fence            patchFence
	Withdrawal       [32]byte
	Restored         patchState
	ControllerExited bool
}

// The original parent, not the inserting process, owns withdrawal. It
// reconstructs all four UUIDs from the original ACK, checks a *new* cut
// on an independent connection, fsyncs one exact withdrawal fence and
// checks the entire original inventory after the single guarded delete.
// This function is also used when the child exits after persisting its ACK.
func (r patchRound) withdraw(ctx context.Context, d *lockedDir, ch patchChannel, cleanExit bool) error {
	p := r.first()
	tx, err := p.mutation(r.Before)
	attempt := patchPin(d, "insert-attempt.v1", sha256.Sum256(tx.request))
	if err != nil || attempt.Inode == 0 {
		return ErrPending
	}
	raw, pin, err := d.nativeRead("insert-receipt.v1", maxActivationReply)
	if err != nil {
		return ErrPending
	}
	attached, err := p.advance(r.Before, raw)
	if err != nil {
		return ErrPending
	}
	peer := r.Anchor.Endpoint
	observation, err := ch.settle(ctx, attached, peer)
	if err != nil {
		return ErrPending
	}
	remove, err := attached.mutation(observation)
	if err != nil {
		return ErrPending
	}
	fence := patchFence{digest(r), sha256.Sum256(raw), sha256.Sum256(remove.request), attached.Added, observation}
	if patchSave(ctx, d, "withdraw-attempt.v1", fence) != nil {
		return ErrPending
	}
	fencePin := patchPin(d, "withdraw-attempt.v1", fence)
	check := ch.check
	ch.check = func(ctx context.Context) bool {
		data, current, err := d.nativeRead("insert-receipt.v1", maxActivationReply)
		return err == nil && current == pin && sha256.Sum256(data) == fence.Receipt &&
			patchPin(d, "insert-attempt.v1", sha256.Sum256(tx.request)) == attempt &&
			fencePin.Inode != 0 && patchPin(d, "withdraw-attempt.v1", fence) == fencePin && check(ctx)
	}
	reply, _, err := ch.exchange(ctx, attached, peer, "", &observation)
	if err != nil {
		return ErrPending
	}
	after, err := attached.advance(observation, reply)
	if err != nil || d.nativeWrite(ctx, "withdraw-receipt.v1", reply, maxActivationReply) != nil {
		return ErrPending
	}
	restored, err := ch.settle(ctx, after, peer)
	if err != nil || !restored.Applied || !ch.check(ctx) {
		return ErrPending
	}
	report := patchReadback{fence, sha256.Sum256(reply), restored, cleanExit}
	if patchSave(ctx, d, "readback.v1", report) != nil {
		return ErrPending
	}
	if !observation.Applied || !cleanExit {
		return ErrPatchRemoved
	}
	return nil
}

// RunIsolatedPatch is deliberately separate from both the web manager and
// the LXC activation protocol. This is a single bounded local-console test,
// never permission to run a container or route packets.
func RunIsolatedPatch(ctx context.Context, approval [32]byte) error {
	if ctx == nil || ctx.Err() != nil || approval == [32]byte{} || !nativeDirectory(patchDir, true).valid() {
		return ErrReview
	}
	c, err := pinLocalManagement(ctx)
	if err != nil {
		return err
	}
	defer c.close()
	d, err := (storage{dir: patchDir}).lockDirectory()
	if err != nil {
		return err
	}
	defer d.close()
	a, before, err := patchPreflight(ctx, d, c)
	if err != nil {
		return err
	}
	if approval != digest(a) || !c.current(ctx) {
		return ErrReview
	}
	r := patchRound{Anchor: a, Before: before, Parent: os.Getpid(), Until: time.Now().UTC().Add(20 * time.Second)}
	if _, err = rand.Read(r.Nonce[:]); err != nil || r.Nonce == [16]byte{} {
		return ErrPrivate
	}
	// Once armed, caller cancellation cannot cut off recovery. The only
	// child has its own shorter deadline and a pidfd captured at spawn.
	recovery, cancel := context.WithDeadline(context.Background(), r.Until)
	defer cancel()
	child, stop := context.WithTimeout(recovery, 7*time.Second)
	defer stop()
	fd := -1
	cmd, pipe, err := startLocalOperator(child, d.storage, &fd, true)
	if err != nil {
		return err
	}
	if fd >= 0 {
		defer syscall.Close(fd)
	}
	r.Child = cmd.Process.Pid
	childID, ok := nativeChildID(int32(r.Parent))
	if fd < 3 || !ok || int32(r.Child) != childID || !nativePipes(int32(r.Parent), childID) ||
		!c.current(ctx) || !a.matches(d) || !r.valid() || patchSave(ctx, d, "intent.v1", r) != nil {
		pipe.close()
		_ = cmd.Wait()
		return ErrReview
	}
	// Even an uncertain write to our pipe must drain any durable receipt.
	intent := patchPin(d, "intent.v1", r)
	sent := c.current(ctx) && r.current(d, intent) && sendOperator(child, pipe, "patch", patchStart{r, intent}) == nil
	if !sent {
		pipe.out.Close()
	}
	exited := cmd.Wait() == nil
	pipe.close()
	ch := patchChannel{openLocalSwitch, func(call context.Context) bool { return call.Err() == nil && r.current(d, intent) }}
	return r.withdraw(recovery, d, ch, sent && exited && c.current(recovery))
}
