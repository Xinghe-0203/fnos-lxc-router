package lxcnic

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// Implemented by the enrolled native owner service, not by either worker.
// Authorize must obtain the four independent approvals for this exact
// proposal and wait until the other three authorities have bound their
// private listeners. It must not return private keys or borrowed FDs.
type NativeOwnerHost struct {
	WorkerSHA256 [32]byte
	Capture      CustodyPeer
	CaptureKey   [ed25519.PublicKeySize]byte
	PeerIDs      [2]uint32
	Authorize    func(context.Context, NativeLaunchProposal) (NativeGrant, error)
	SignCustody  func(context.Context, [32]byte) ([ed25519.SignatureSize]byte, error)
	Decide       NativeDecider
}

func (h NativeOwnerHost) ready() bool {
	return decodeNativePins(nativeTrust) != (labPins{}) && h.WorkerSHA256 != [32]byte{} && h.Capture.configured() && h.CaptureKey != [32]byte{} && h.CaptureKey != [32]byte{1} &&
		h.Authorize != nil && h.SignCustody != nil && h.Decide != nil
}

// The transfer remains inline with holdNativeVeth and is never reconstructed
// from a persisted record. Do not allow injection of another transfer
// continuation or introduce this path into the no-NIC or disk-only worker.
func (w *vethOwnerWork) bindNativeOVS(h NativeOwnerHost) error {
	if w == nil || w.offerOVS != nil || !h.ready() {
		return ErrNoLabProvider
	}
	w.offerOVS = func(ctx context.Context, o vethTransferOffer) {
		_ = o.ServeNativeOVS(ctx, h)
	}
	return nil
}

func pinWorkerImage(want [32]byte) (*os.File, error) {
	if want == [32]byte{} || !nativeDirectory(filepath.Dir(nativeWorkerImage), false).valid() {
		return nil, ErrPrivate
	}
	f, err := os.OpenFile(nativeWorkerImage, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrPrivate
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) != 0 ||
		st.Mode().Perm()&0111 == 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Size() < 1 || st.Size() > 64<<20 {
		f.Close()
		return nil, ErrPrivate
	}
	hash := sha256.New()
	n, e := io.Copy(hash, io.LimitReader(f, st.Size()+1))
	after, err := f.Stat()
	if e != nil || err != nil || switchIdentity(after) != switchIdentity(st) || n != st.Size() ||
		[32]byte(hash.Sum(nil)) != want {
		f.Close()
		return nil, ErrPrivate
	}
	return f, nil
}

func (o vethTransferOffer) ServeNativeOVS(ctx context.Context, h NativeOwnerHost) error {
	if ctx == nil || ctx.Err() != nil || !h.ready() || !rootOperatorScope().local(0) || o.guarded == nil ||
		o.guarded.life == nil || o.guarded.life.Err() != nil || o.Current == nil || !o.Current(ctx) ||
		time.Until(o.Until) <= 20*time.Second || time.Until(o.Until) > 90*time.Second ||
		!nativeDirectory(nativeRuntime, true).valid() || !nativeDirectory(nativeArchive, true).valid() {
		return ErrNoLabProvider
	}
	image, err := pinWorkerImage(h.WorkerSHA256)
	if err != nil {
		return err
	}
	defer image.Close()
	read, signal, err := os.Pipe()
	if err != nil {
		return ErrPrivate
	}
	defer read.Close()
	// No caller-supplied process path or arguments. Execute the checked
	// inode, not a second name lookup. The owner's identity, netlink,
	// custody and signing handles must stay close-on-exec throughout.
	cmd := exec.Command("/proc/self/fd/4")
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{read, image}
	if err = cmd.Start(); err != nil {
		signal.Close()
		return ErrPrivate
	}
	_ = read.Close()
	defer func() {
		// Closing a refused startup pipe lets the supervisor exit without
		// launching its controller. No kill on operator cancellation.
		_ = signal.Close()
		_ = cmd.Wait()
	}()
	sup, err := nativeActor(int32(cmd.Process.Pid), h.WorkerSHA256)
	if err != nil || ctx.Err() != nil {
		return ErrPending
	}
	dir := nativeRuntime + "/" + strconv.Itoa(cmd.Process.Pid)
	if os.Mkdir(dir, 0700) != nil {
		return ErrPending
	}
	a := labAssignment{Prepared: o.Prepared, Generation: o.Generation, Containment: o.Guard, Transfer: o.Ref, Until: o.Until}
	if _, err := rand.Read(a.Launch[:]); err != nil {
		return ErrPending
	}
	p := NativeLaunchProposal{Assignment: a, Boot: nativeBoot(), Supervisor: sup, Capture: h.Capture, CaptureKey: h.CaptureKey, PeerIDs: h.PeerIDs, Rendezvous: nativeDirectory(dir, true), Archive: nativeDirectory(nativeArchive, true)}
	if p.Boot == [32]byte{} || !p.Rendezvous.valid() || !p.Archive.valid() ||
		a.id(decodeNativePins(nativeTrust)) == [32]byte{} || !o.Current(ctx) {
		return ErrPending
	}
	g, err := h.Authorize(ctx, p)
	if err != nil || ctx.Err() != nil || g.Permit.Proposal != p || !o.Current(ctx) ||
		time.Until(a.Until) <= 19*time.Second || g.publish(ctx) != nil {
		return ErrPending
	}
	approval := g.Permit.approval(decodeNativePins(nativeTrust))
	var authority *custodyOwner
	s := &nativeServer{actor: NativeOwner}
	s.attach = func(c context.Context, role writeRole, l *CustodyLink) error {
		if role == supervisorWithdraw && authority == nil {
			owner, e := o.newResponder(c, approval, sup, l, h.SignCustody)
			if e != nil {
				return e
			}
			authority = owner
			return nil
		}
		if role != controllerInsert || authority == nil {
			return ErrPending
		}
		return authority.addController(l.Peer(), l)
	}
	s.answer = func(c context.Context, l *CustodyLink) error {
		if authority == nil {
			return ErrPending
		}
		return authority.answer(c, l)
	}
	s.decide = func(c context.Context, d NativeDecision) ([64]byte, error) {
		var sig [64]byte
		if authority == nil || d.Authority != NativeOwner || d.Worker != authority.controller.Peer() {
			return sig, ErrPending
		}
		w := custodyWorker{controllerInsert, d.Worker}
		ok := o.guarded.use(c, func(c context.Context, read custodyRead) bool {
			before, current := read()
			if !current || !authority.live(w) || !authority.claimed(before, w) {
				return false
			}
			signed, e := h.Decide(c, d)
			after, current := read()
			if e != nil || !current || before != after || !authority.live(w) {
				return false
			}
			sig = signed
			return true
		})
		if !ok {
			return [64]byte{}, ErrPending
		}
		return sig, nil
	}
	return s.serve(o.guarded.life, g, func() error {
		for _, lane := range nativeLanes {
			if !nativeSocket(lane.path(g.Permit, true)) {
				return ErrNoLabProvider
			}
		}
		if ctx.Err() != nil || !o.Current(ctx) || !sup.Current() || time.Until(a.Until) <= 19*time.Second {
			return ErrPending
		}
		hash := digest(g)
		n, err := signal.Write(hash[:])
		if err != nil || n != len(hash) {
			return ErrPending
		}
		return signal.Close()
	})
}
