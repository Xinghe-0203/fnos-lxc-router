package lxcnic

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	birthArmMagic = "FVR-BA01"
	birthArmSize  = len(birthArmMagic) + 5*sha256.Size + 4
)

// A narrowly scoped client for a platform which can continuously capture
// both original netdev objects at registration. It is not such a platform:
// Linux's normal NLMSG_ERROR success ACK supplies neither object handle.
// Never manufacture them by resolving either name or index after a send.
// No listener, namespace entry, socket creation, key import or panel API.
type nativeVethBirth struct {
	authority vethBirthAuthority
	channel   *CustodyLink // dedicated, preconnected by these actual processes
	used      atomic.Bool
}

// This approval and both executable identities come from independent
// provisioning. The capture service is not the switch, guest or owner.
type vethBirthAuthority struct {
	Plan          vethCreatePlan
	Owner, Source CustodyPeer
	Key           [ed25519.PublicKeySize]byte
}

func (a vethBirthAuthority) valid() bool {
	left := time.Until(a.Plan.Until)
	if !a.Plan.valid() || left <= 0 || left > 90*time.Second || a.Key == [32]byte{} || a.Key == [32]byte{1} ||
		a.Owner.Cred.Pid == a.Source.Cred.Pid || a.Owner.SHA256 == a.Source.SHA256 ||
		sameSwitchObject(a.Owner.image(), a.Source.image()) {
		return false
	}
	sw := a.Plan.Owner.Target.Link.Switch
	for _, peer := range []CustodyPeer{a.Owner, a.Source} {
		if !peer.configured() || peer.Cred.Pid == a.Plan.Owner.PID || peer.Cred.Pid == sw.PID ||
			sameSwitchObject(peer.image(), sw.Executable) {
			return false
		}
	}
	return true
}

type nativeBirthSession struct {
	auth      vethBirthAuthority
	channel   *CustodyLink
	fence     *vethCreateFence
	nonce     [32]byte
	armed     [ed25519.SignatureSize]byte
	attempted atomic.Bool
}

func (b *nativeVethBirth) open(ctx context.Context, p vethCreatePlan) (*nativeBirthSession, error) {
	if b == nil || !b.used.CompareAndSwap(false, true) {
		return nil, ErrLease
	}
	s := &nativeBirthSession{auth: b.authority, channel: b.channel}
	if ctx == nil || ctx.Err() != nil || s.auth.Plan != p || !s.current() ||
		!s.auth.Owner.Current() || !s.auth.Source.Current() || !s.current() || ctx.Err() != nil {
		s.channel.Close()
		return nil, ErrLease
	}
	return s, nil
}

func (s *nativeBirthSession) current() bool {
	return s.auth.valid() && s.auth.Owner.Cred.Pid == int32(os.Getpid()) && s.auth.Owner.live() &&
		s.channel.Peer() == s.auth.Source && s.channel.current(true)
}

// Rebuild the only admissible request. The signed arm binds the exact
// protected marker, approval, process generations, challenge, fresh nonce,
// host port and wire digest, not a general "ready" bit. No FD numbers,
// device names, paths or raw netlink request leave the owner.
func (s *nativeBirthSession) request(v vethVacant, wire []byte) (packet, challenge []byte) {
	if !s.auth.valid() || v.Review.Plan != s.auth.Plan || v.Review.Challenge == [32]byte{} ||
		s.nonce == [32]byte{} || s.nonce == v.Review.Challenge || len(wire) < syscall.NLMSG_HDRLEN ||
		s.fence == nil || s.fence.digest == [32]byte{} {
		return nil, nil
	}
	seq := binary.NativeEndian.Uint32(wire[8:])
	packet = v.wire(v.Review, seq)
	if seq&1 == 0 || packet == nil || !bytes.Equal(packet, wire) {
		return nil, nil
	}
	sum := sha256.Sum256(packet)
	if s.fence.digest != digest(vethCreateHold{vethCreateSchema, v.Review, sum}) {
		return nil, nil
	}
	arm := NativeCaptureArm{Review: v.Review, Owner: s.auth.Owner, Source: s.auth.Source, Key: s.auth.Key,
		HostPort: v.HostPort, Nonce: s.nonce, Wire: sum, Marker: s.fence.digest}
	frame, err := arm.SignatureInput()
	if err != nil {
		return nil, nil
	}
	return packet, frame[:]
}

func (s *nativeBirthSession) arm(ctx context.Context, v vethVacant, wire []byte, fence *vethCreateFence) error {
	if ctx == nil || s.fence != nil || fence == nil || fence.file == nil || fence.stable == nil || !fence.stable() ||
		!s.current() || ctx.Err() != nil {
		return ErrPending
	}
	s.fence = fence
	if _, err := rand.Read(s.nonce[:]); err != nil {
		return ErrPending
	}
	_, q := s.request(v, wire)
	if q == nil || s.channel.once(ctx, func(call context.Context) bool {
		return s.channel.send(call, q) && s.channel.receive(call, s.armed[:]) &&
			ed25519.Verify(s.auth.Key[:], q, s.armed[:])
	}) != nil || !s.current() || !fence.stable() {
		return ErrPending
	}
	return nil
}

// The sender holds both descriptors with RawConn.Control, including the
// guest FD referenced by IFLA_NET_NS_FD. One syscall to a kernel unicast
// destination; never resubmit, even on EINTR/EAGAIN. A possibly sent
// request with no clean ACK still needs independent custody/quarantine.
func (s *nativeBirthSession) send(ctx context.Context, files nativeVethFiles, v vethVacant, wire []byte) (int, vethAnswer, []byte) {
	var answer vethAnswer
	var attempted []byte
	var written int
	// Spend the attempt at the sender itself, even if validation fails.
	if ctx == nil || !s.attempted.CompareAndSwap(false, true) {
		return 0, answer, nil
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	packet, q := s.request(v, wire)
	p := s.auth.Plan
	if packet == nil || !ed25519.Verify(s.auth.Key[:], q, s.armed[:]) ||
		files.bound != (vethGeneration{p.Owner, p.Init, p.Root, p.Ends}) || !files.pinsIntact(false) ||
		!s.current() || !p.Ends[0].NS.same("/proc/thread-self/ns/net") || ctx.Err() != nil {
		return 0, answer, nil
	}
	route, peer := files.ends[0].route, files.ends[1].namespace
	if vethHeld(route, os.ModeSocket, 0) != p.Ends[0].Route || vethHeld(peer, 0, 0x6e736673) != p.Ends[1].NS {
		return 0, answer, nil
	}
	ok := vethControl(route, func(fd uintptr) bool {
		return vethControl(peer, func(guest uintptr) bool {
			const solNetlink = 270
			port, bound := vethPort(int(fd), p.Ends[0].NS)
			kind, e := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
			ignored, err := syscall.GetsockoptInt(int(fd), solNetlink, syscall.NETLINK_NO_ENOBUFS)
			if !bound || port != v.HostPort || guest != uintptr(v.GuestFD) || e != nil || kind != syscall.SOCK_RAW ||
				err != nil || ignored != 0 || !s.channel.current(true) || !s.fence.stable() || !vethQueueEmpty(int(fd)) || ctx.Err() != nil {
				return false
			}
			attempted = q
			written, err = syscall.SendmsgN(int(fd), packet, nil, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}, syscall.MSG_DONTWAIT)
			if err != nil || written != len(packet) {
				return false
			}
			var buf [2*syscall.NLMSG_HDRLEN + 4]byte
			n, extra, flags, from, err := syscall.Recvmsg(int(fd), buf[:], nil, syscall.MSG_DONTWAIT)
			src, ok := from.(*syscall.SockaddrNetlink)
			if err != nil || !ok || extra != 0 || n != len(buf) || !vethQueueEmpty(int(fd)) {
				return false
			}
			answer = vethAnswer{port, *src, flags, buf[:]}
			return vethCreateAck(answer, packet, port)
		})
	})
	if !ok {
		answer = vethAnswer{}
	}
	return written, answer, attempted
}

func (s *nativeBirthSession) exchange(ctx context.Context, files nativeVethFiles, v vethVacant, wire []byte, take takeVethBirth) (int, vethAnswer, vethHandoff, error) {
	var n int
	var answer vethAnswer
	var ticket vethHandoff
	if take == nil || s.channel.once(ctx, func(call context.Context) bool {
		var q []byte
		n, answer, q = s.send(call, files, v, wire)
		if q == nil || call.Err() != nil {
			return false
		}
		// Even with a lost ACK, offer the original descriptors for
		// quarantine. A valid signature does NOT turn a lost ACK into success.
		ticket = s.collect(call, q, take)
		return ticket != (vethHandoff{}) && n == len(wire) && vethCreateAck(answer, wire, v.HostPort) &&
			s.fence.stable() && s.current()
	}) != nil {
		return 0, vethAnswer{}, vethHandoff{}, ErrPending
	}
	return n, answer, ticket, nil
}
