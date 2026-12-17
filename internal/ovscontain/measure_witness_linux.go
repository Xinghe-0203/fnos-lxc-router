package ovscontain

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"fnos-router/internal/lxcnic"
)

// External policy appliance client. No listener, key generation or signer.
// Only an independently approved live service may assert exclusive custody,
// continuous external isolation, verified management reachability, inhibition
// of DHCP/RA and all bypass paths including tc/XDP and hardware offload.
// A local kernel observation alone is never authority to arm a guard.
type measurementWitness struct {
	policy, public [32]byte
	roles          [4][32]byte
	peer           lxcnic.CustodyPeer
	socket         node
	conn           *net.UnixConn
}

// Policy and keys are pinned before the plan is constructed. The launcher
// must additionally match the four pins to its admitted custody roles and
// exclude the independent service's PID, executable and descriptors.
func (w measurementWitness) fence() [32]byte {
	if w.policy == [32]byte{} || w.public == [32]byte{} || w.public == w.policy ||
		w.peer.Cred.Pid <= 1 || w.peer.Cred.Uid != 0 || w.peer.Cred.Gid != 0 || w.peer.Born == 0 ||
		w.peer.Device == 0 || w.peer.Inode == 0 || w.peer.Changed.Sec <= 0 || w.peer.Changed.Nsec < 0 || w.peer.Changed.Nsec >= 1e9 ||
		w.peer.SHA256 == [32]byte{} || w.socket.Device == 0 || w.socket.Inode == 0 {
		return [32]byte{}
	}
	for i, k := range w.roles {
		if k == [32]byte{} || k == w.public || slices.Contains(w.roles[:i], k) {
			return [32]byte{}
		}
	}
	return measureDigest("fnos-guardian-external-fence/v1", struct {
		Policy, Public [32]byte
		Roles          [4][32]byte
		Peer           lxcnic.CustodyPeer
		Socket         node
	}{w.policy, w.public, w.roles, w.peer, w.socket})
}

func (w measurementWitness) current() bool {
	if w.conn == nil || w.peer.Cred.Pid == int32(os.Getpid()) || !w.peer.Current() {
		return false
	}
	raw, err := w.conn.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(n uintptr) {
		fd := int(n)
		var st syscall.Stat_t
		flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, n, syscall.F_GETFD, 0)
		mode, _, e2 := syscall.Syscall(syscall.SYS_FCNTL, n, syscall.F_GETFL, 0)
		if fd < 3 || e != 0 || e2 != 0 || flags&syscall.FD_CLOEXEC == 0 || mode&syscall.O_NONBLOCK == 0 ||
			syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFSOCK ||
			w.socket != (node{uint64(st.Dev), st.Ino}) {
			return
		}
		for _, check := range [][2]int{{syscall.SO_TYPE, syscall.SOCK_SEQPACKET}, {syscall.SO_DOMAIN, syscall.AF_UNIX}, {syscall.SO_ACCEPTCONN, 0}, {syscall.SO_PASSCRED, 1}} {
			v, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, check[0])
			if err != nil || v != check[1] {
				return
			}
		}
		// Do not trigger SO_PASSCRED's implicit local bind.
		for _, query := range []func(int) (syscall.Sockaddr, error){syscall.Getsockname, syscall.Getpeername} {
			a, err := query(fd)
			addr, unix := a.(*syscall.SockaddrUnix)
			if err != nil || !unix || !filepath.IsAbs(addr.Name) {
				return
			}
		}
		who, err := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		ok = err == nil && who != nil && *who == w.peer.Cred && empty(fd)
	})
	return err == nil && ok
}

// ReadMsgUnix receives ancillary descriptors with CLOEXEC. Dispose of
// any rights even when rejecting an unexpected or truncated datagram.
func (w measurementWitness) sender(oob []byte, flags int) bool {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	for _, m := range msgs {
		if m.Header.Level == syscall.SOL_SOCKET && m.Header.Type == syscall.SCM_RIGHTS && len(m.Data)%4 == 0 {
			rights, _ := syscall.ParseUnixRights(&m)
			for _, fd := range rights {
				_ = syscall.Close(fd)
			}
		}
	}
	if err != nil || flags&^syscall.MSG_CMSG_CLOEXEC != 0 || len(msgs) != 1 || len(oob) != syscall.CmsgSpace(syscall.SizeofUcred) ||
		len(msgs[0].Data) != syscall.SizeofUcred {
		return false
	}
	who, err := syscall.ParseUnixCredentials(&msgs[0])
	return err == nil && who != nil && *who == w.peer.Cred
}

// Signed input is the exact 104-byte question followed by its one-byte
// phase. A zero cut requests a fresh phase; a nonzero cut requires the
// authority's independent confirmation of that very same local projection.
type measurementQuestion [104]byte

func measureAsk(binding, nonce, cut [32]byte) measurementQuestion {
	if binding == [32]byte{} || nonce == [32]byte{} || binding == nonce || nonce == cut || binding == cut {
		return measurementQuestion{}
	}
	var q measurementQuestion
	copy(q[:8], "FVR-MW01")
	copy(q[8:40], binding[:])
	copy(q[40:72], nonce[:])
	copy(q[72:], cut[:])
	return q
}
func (w measurementWitness) verify(q measurementQuestion, b []byte) measurementPhase {
	if string(q[:8]) != "FVR-MW01" || w.public == [32]byte{} || len(b) != ed25519.SignatureSize+1 {
		return 0
	}
	phase := measurementPhase(b[0])
	if phase < measureDetached || phase > measureWithdrawn || !ed25519.Verify(w.public[:], append(q[:], byte(phase)), b[1:]) {
		return 0
	}
	return phase
}

func (w measurementWitness) ask(ctx context.Context, binding, cut [32]byte) measurementPhase {
	var nonce [32]byte
	deadline, bounded := ctx.Deadline()
	if _, err := rand.Read(nonce[:]); err != nil || !bounded || ctx.Err() != nil || !w.current() || ctx.Err() != nil {
		return 0
	}
	q := measureAsk(binding, nonce, cut)
	if q == (measurementQuestion{}) || w.conn.SetDeadline(deadline) != nil {
		return 0
	}
	n, m, err := w.conn.WriteMsgUnix(q[:], nil, nil)
	if err != nil || n != len(q) || m != 0 || ctx.Err() != nil {
		return 0
	}
	var b [1 + ed25519.SignatureSize]byte
	oob := make([]byte, syscall.CmsgSpace(syscall.SizeofUcred))
	n, m, flags, _, err := w.conn.ReadMsgUnix(b[:], oob)
	if m < 0 || m > len(oob) || !w.sender(oob[:m], flags) || err != nil || n != len(b) || ctx.Err() != nil || !w.current() ||
		ctx.Err() != nil || !time.Now().Before(deadline) {
		return 0
	}
	return w.verify(q, b[:])
}

func measureTransition(last, next measurementPhase, armed bool) bool {
	if last == 0 || !armed {
		return (last == 0 || last == measureDetached) && next == measureDetached
	}
	return last >= measureDetached && last <= measureWithdrawn && next >= measureDetached && next <= measureWithdrawn && (next == last || next == last+1)
}

// Returns an UNARMED guard. Measurements and the policy appliance must
// agree before construction and every subsequent guard observation. No
// implicit arming, local approval, reconnection or recovery from an unknown
// policy response. The guardian retains the originals for the entire round.
func newMeasuredGuard(ctx context.Context, p plan, obs *measurementPins, w measurementWitness) (*guard, error) {
	if ctx == nil || ctx.Err() != nil || obs == nil || !obs.anchor.valid(p) || obs.anchor.ProbeIPv4 != [4]byte{} || obs.anchor.ProbePrefix != 0 || w.conn == nil ||
		time.Until(p.Until) <= 0 || time.Until(p.Until) > 2*time.Minute ||
		w.fence() != p.Fence || w.socket == p.Socket || slices.Contains(obs.anchor.Routes[:], w.socket) ||
		obs.anchor.PID == w.peer.Cred.Pid || os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, errUnwitnessed
	}
	files := *obs
	binding := measureDigest("fnos-guardian-original-pins/v1", struct {
		Plan   plan
		Anchor measurementAnchor
	}{p, files.anchor})
	g := &guard{want: p, hold: files.original.session}
	var last measurementPhase
	series := 0
	failed := false
	// Construction has no concurrent readers. After construction, all
	// calls are serialized by the guard's existing exclusive lock.
	g.measure = func(parent context.Context) (plan, error) {
		if failed || parent == nil || parent.Err() != nil {
			return plan{}, errUnwitnessed
		}
		failed = true
		call, cancel := context.WithDeadline(parent, minTime(time.Now().Add(2*time.Second), p.Until))
		defer cancel()
		if !hold(files.original.socket, p.Socket, syscall.S_IFSOCK, 0x534f434b, func(fd int) bool { return p.owns(fd) && empty(fd) }) {
			return plan{}, errUnwitnessed
		}
		phase := w.ask(call, binding, [32]byte{})
		// The guard records exactly one new challenge at the start of
		// each run. A kernel operation cannot straddle a phase change.
		if !measureTransition(last, phase, g.bound.Table != 0) ||
			!g.live && last != 0 && series == len(g.seen) && phase != last {
			return plan{}, errUnwitnessed
		}
		cut, err := files.read(call, p, phase)
		if err != nil || cut.Phase != phase || cut.Baseline != p.Baseline || call.Err() != nil {
			return plan{}, errUnwitnessed
		}
		digest := measureDigest("fnos-guardian-kernel-cut/v1", cut)
		if digest == [32]byte{} || w.ask(call, binding, digest) != phase || call.Err() != nil {
			return plan{}, errUnwitnessed
		}
		last, series, failed = phase, len(g.seen), false
		observed := p
		observed.Baseline, observed.Device, observed.Index, observed.Peer, observed.MTU, observed.MAC = cut.Baseline, cut.Host.ID, cut.Host.Index, cut.Peer.Index, cut.Host.MTU, cut.Host.MAC
		return observed, nil
	}
	if got, err := g.measure(ctx); err != nil || got != p || ctx.Err() != nil {
		return nil, errUnwitnessed
	}
	return g, nil
}
