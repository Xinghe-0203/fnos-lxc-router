package lxcnic

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"os"
	"slices"
	"sync/atomic"
	"syscall"
	"time"
)

// NativeCaptureHost belongs only in a separately provisioned registration
// service. Review (including its one-time challenge) and the port ID of
// the owner's already bound route socket must be independently known,
// never learned from the request. No callback here receives a private key,
// raw signing challenge, netlink message, arbitrary path or executable.
//
// Arm must independently check the approval, marker, live external fence
// and install an exclusive registration watch *before* signing. Registered
// must use the original event from that watch while containment continues.
// Neither cancellation nor delivery releases its handles or its fence.
type NativeCaptureHost struct {
	Review        NativeCreationReview
	Owner, Source CustodyPeer
	Key           [ed25519.PublicKeySize]byte
	HostPort      uint32
	Arm           func(context.Context, NativeCaptureArm) ([ed25519.SignatureSize]byte, error)
	Registered    func(context.Context, NativeCaptureArm) (NativeCaptureOffer, error)
}

// Only the original arm and the bound, observed pair are signable.
// The wire and marker hashes are commitments, not proof of an event.
type NativeCaptureArm struct {
	Review              NativeCreationReview
	Owner, Source       CustodyPeer
	Key                 [ed25519.PublicKeySize]byte
	HostPort            uint32
	Nonce, Wire, Marker [32]byte
}

func (a NativeCaptureArm) authority() vethBirthAuthority {
	return vethBirthAuthority{a.Review.Plan, a.Owner, a.Source, a.Key}
}

func (a NativeCaptureArm) SignatureInput() ([birthArmSize]byte, error) {
	var frame [birthArmSize]byte
	r, zero := a.Review, [32]byte{}
	if !a.authority().valid() || a.Key == [32]byte{1} || a.HostPort == 0 ||
		r.Challenge == zero || r.Challenge == r.Plan.Watch || r.Challenge == r.Plan.Owner.Epoch ||
		a.Nonce == zero || a.Nonce == r.Challenge || a.Wire == zero || a.Marker == zero ||
		a.Marker != digest(vethCreateHold{vethCreateSchema, r, a.Wire}) {
		return frame, ErrReview
	}
	authority := digest(a.authority())
	copy(frame[:8], birthArmMagic)
	copy(frame[8:40], authority[:])
	copy(frame[40:72], a.Nonce[:])
	copy(frame[72:104], r.Challenge[:])
	copy(frame[104:136], a.Wire[:])
	copy(frame[136:168], a.Marker[:])
	binary.BigEndian.PutUint32(frame[168:], a.HostPort)
	return frame, nil
}

func (h NativeCaptureHost) decode(frame [birthArmSize]byte) (NativeCaptureArm, error) {
	a := NativeCaptureArm{Review: h.Review, Owner: h.Owner, Source: h.Source,
		Key: h.Key, HostPort: h.HostPort, Nonce: [32]byte(frame[40:72]),
		Wire: [32]byte(frame[104:136]), Marker: [32]byte(frame[136:168])}
	if expected, err := a.SignatureInput(); err != nil || expected != frame {
		return NativeCaptureArm{}, ErrReview
	}
	return a, nil
}

// The event describes the actual registration. GuestFD is an observed
// number from the owner's call, NOT an FD to open in this process.
// Devices are the original independently recorded sysfs identities in
// host/guest order. No post-ACK name or interface-index lookup qualifies.
type NativeCaptureDevice = vethNode
type NativeCaptureEvent struct {
	Arm                         NativeCaptureArm
	HostPort, Sequence, GuestFD uint32
	Wire                        [32]byte // independently measured at registration, not copied from Arm
	Devices                     [2]NativeCaptureDevice
}

const birthStatementSize = 8 + sha256.Size + 4*8

func (e NativeCaptureEvent) SignatureInput() ([birthStatementSize]byte, error) {
	var b [birthStatementSize]byte
	frame, err := e.Arm.SignatureInput()
	p := e.Arm.Review.Plan
	if err != nil || e.HostPort != e.Arm.HostPort || e.Wire != e.Arm.Wire || e.Sequence&1 == 0 {
		return b, ErrReview
	}
	packet := vethCreateWire(p.Owner.Target, e.GuestFD, e.Sequence)
	if packet == nil || sha256.Sum256(packet) != e.Arm.Wire {
		return b, ErrReview
	}
	g := vethGeneration{p.Owner, p.Init, p.Root, p.Ends}
	for i := range g.Ends {
		g.Ends[i].Device = e.Devices[i]
	}
	if !g.valid(p.Owner.Target, p.Owner.Epoch) {
		return b, ErrReview
	}
	hash := sha256.Sum256(frame[:])
	copy(b[:8], "FVR-BP01")
	copy(b[8:40], hash[:])
	for i, n := range e.Devices {
		binary.BigEndian.PutUint64(b[40+16*i:], n.Dev)
		binary.BigEndian.PutUint64(b[48+16*i:], n.Ino)
	}
	return b, nil
}

type NativeCaptureOffer struct {
	Event     NativeCaptureEvent
	Originals [2]*os.File
	Signature [ed25519.SignatureSize]byte
}

func (o NativeCaptureOffer) proof(a NativeCaptureArm) ([birthProofSize]byte, error) {
	var out [birthProofSize]byte
	statement, err := o.Event.SignatureInput()
	if err != nil || o.Event.Arm != a || !ed25519.Verify(a.Key[:], statement[:], o.Signature[:]) {
		return out, ErrReview
	}
	copy(out[:32], statement[40:])
	copy(out[32:], o.Signature[:])
	return out, nil
}

func (o NativeCaptureOffer) intact() bool {
	p := o.Event.Arm.Review.Plan
	for i, expected := range p.Owner.Target.Link.vethEnds() {
		f, id := o.Originals[i], o.Event.Devices[i]
		if !ownsVethPin(f, id) || vethHeld(f, os.ModeDir, 0x62656572) != id || !expected.inSysfs(f) {
			return false
		}
	}
	return true
}

// Pin both file descriptions across the one sendmsg. No retry on a
// short/uncertain result. The kernel passes copies; these are not ours
// to close. No other lane uses a rights-bearing send.
func (o NativeCaptureOffer) writePair(ctx context.Context, conn *net.UnixConn, a NativeCaptureArm) bool {
	if ctx == nil || ctx.Err() != nil || conn == nil || o.Event.Devices[0] == o.Event.Devices[1] {
		return false
	}
	for i, f := range o.Originals {
		if !ownsVethPin(f, o.Event.Devices[i]) || vethHeld(f, os.ModeDir, 0) != o.Event.Devices[i] {
			return false
		}
	}
	proof, err := o.proof(a)
	if err != nil {
		return false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	return vethControl(o.Originals[0], func(host uintptr) bool {
		return vethControl(o.Originals[1], func(guest uintptr) bool {
			if host == guest || host < 3 || guest < 3 || ctx.Err() != nil {
				return false
			}
			rights := syscall.UnixRights(int(host), int(guest))
			sent := false
			err := raw.Control(func(fd uintptr) {
				kind, e := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
				if e != nil || kind != syscall.SOCK_SEQPACKET || ctx.Err() != nil || !vethQueueEmpty(int(fd)) {
					return
				}
				n, err := syscall.SendmsgN(int(fd), proof[:], rights, nil, syscall.MSG_DONTWAIT|syscall.MSG_NOSIGNAL)
				sent = err == nil && n == len(proof)
			})
			return err == nil && sent && ctx.Err() == nil
		})
	})
}

// A dedicated source reserves one lifetime slot even if its response is
// lost or its watch is interrupted. It must also exclude reuse durably at
// the external registration authority; this process cannot prove that.
type nativeCaptureSlot struct{ spent atomic.Bool }

var captureSlot nativeCaptureSlot

func (slot *nativeCaptureSlot) signArm(ctx context.Context, h NativeCaptureHost, frame [birthArmSize]byte) (NativeCaptureArm, [ed25519.SignatureSize]byte, error) {
	var none [ed25519.SignatureSize]byte
	a, err := h.decode(frame)
	if err != nil || ctx == nil || ctx.Err() != nil || h.Arm == nil || !slot.spent.CompareAndSwap(false, true) {
		return NativeCaptureArm{}, none, ErrPending
	}
	signature, err := h.Arm(ctx, a)
	if err != nil || ctx.Err() != nil || !a.authority().valid() || !ed25519.Verify(a.Key[:], frame[:], signature[:]) {
		return NativeCaptureArm{}, none, ErrPending
	}
	return a, signature, nil
}

func (h NativeCaptureHost) current(l *CustodyLink) bool {
	return h.Source.Cred.Pid == int32(os.Getpid()) && h.Source.live() &&
		h.Owner == l.Peer() && l.current(true) && time.Until(h.Review.Plan.Until) > 0
}

// ServeNativeCapture consumes one dedicated channel. The provider, not
// this transport, owns the only two original descriptors and coordinates
// independent containment. Even a sent proof is not an ACK or permission
// to insert a port. No call returns a release/cleanup indication.
func ServeNativeCapture(ctx context.Context, h NativeCaptureHost, l *CustodyLink) error {
	defer l.Close()
	pins := decodeNativePins(nativeTrust)
	auth := vethBirthAuthority{h.Review.Plan, h.Owner, h.Source, h.Key}
	if ctx == nil || ctx.Err() != nil || pins == (labPins{}) || slices.Contains(pins[:], h.Key) ||
		h.Key == [32]byte{1} || h.HostPort == 0 || !auth.valid() || h.Arm == nil || h.Registered == nil ||
		!rootOperatorScope().local(0) || h.Source.Cred.Pid != int32(os.Getpid()) ||
		h.Owner != l.Peer() || !h.Owner.Current() || !h.Source.Current() || !l.Current() {
		return ErrNoLabProvider
	}
	// The original owner may still be in the human review. Do not spend
	// its short exchange budget until the first authenticated packet.
	return l.turn(ctx, time.Until(h.Review.Plan.Until), func(call context.Context) bool {
		var frame [birthArmSize]byte
		if !l.receive(call, frame[:]) || !h.current(l) {
			return false
		}
		arm, cancel := context.WithTimeout(call, 2*time.Second)
		deadline, _ := arm.Deadline()
		a, signature, err := captureSlot.signArm(arm, h, frame)
		armed := err == nil && h.current(l) && arm.Err() == nil && l.state.conn.SetWriteDeadline(deadline) == nil && l.send(arm, signature[:])
		cancel()
		if !armed {
			return false
		}
		offer, err := h.Registered(call, a)
		if err != nil || call.Err() != nil || !h.current(l) {
			return false
		}
		if offer.Event.Arm != a || !offer.intact() || !h.current(l) ||
			!offer.writePair(call, l.state.conn, a) || !offer.intact() {
			return false
		}
		// Keep the peer open while the owner checks the descriptor copies.
		// Its empty-queue check rejects even EOF. No further inbound frame
		// is valid. Read discards ancillary data; neither EOF nor timeout
		// proves that the owner kept a pair or the watch can be retired.
		var extra [1]byte
		_, _ = l.state.conn.Read(extra[:])
		return false
	})
}
