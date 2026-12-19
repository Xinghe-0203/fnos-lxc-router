package lxcnic

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"fnos-router/internal/lxcreview"
)

// CustodyPeer is independently provisioned for this actor in this launch.
// Never learn these pins from a request, a file next to the catalog, or the
// socket itself. This narrow profile admits only dedicated root services in
// the host namespaces, not the application account or a socket broker.
type CustodyPeer struct {
	Cred                syscall.Ucred
	Born, Device, Inode uint64
	Changed             syscall.Timespec
	SHA256              [32]byte
}

func (p CustodyPeer) configured() bool {
	return p.Cred.Pid > 1 && p.Cred.Uid == 0 && p.Cred.Gid == 0 && p.Born != 0 &&
		p.Device != 0 && p.Inode != 0 && p.Changed.Sec > 0 && p.Changed.Nsec >= 0 && p.Changed.Nsec < 1e9 && p.SHA256 != [32]byte{}
}

func (p CustodyPeer) image() switchFile { return switchFile{p.Device, p.Inode, p.Changed} }

func (p CustodyPeer) checkImage(st os.FileInfo) bool {
	return st != nil && st.Mode().IsRegular() && st.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) == 0 &&
		st.Mode().Perm()&0111 != 0 && st.Size() > 0 && st.Size() <= 64<<20 &&
		st.Sys().(*syscall.Stat_t).Uid == 0 && switchIdentity(st) == p.image()
}

func (p CustodyPeer) executable() string {
	return "/proc/" + strconv.Itoa(int(p.Cred.Pid)) + "/exe"
}

// The content pin is checked at admission. Every packet also checks the
// same kernel file identity and ctime, credentials and process birth.
func (p CustodyPeer) live() bool {
	pid := p.Cred.Pid
	if !p.configured() {
		return false
	}
	path := filepath.Dir(p.executable())
	proc, err := os.Open(path)
	if err != nil {
		return false
	}
	defer proc.Close()
	if !vethHeld(proc, os.ModeDir, 0x9fa0).valid() ||
		switchStart(pid, vethLeaf(proc, "stat", 4096)) != p.Born ||
		!lxcreview.RootAccount(vethLeaf(proc, "status", 65536)) {
		return false
	}
	for _, ns := range []string{"pid", "user", "mnt", "net"} {
		a, e := os.Stat("/proc/1/ns/" + ns)
		b, f := os.Stat(path + "/ns/" + ns)
		if e != nil || f != nil || !os.SameFile(a, b) || !sameManagementNamespace(ns) {
			return false
		}
	}
	name, e := os.Readlink(p.executable())
	st, err := os.Stat(p.executable())
	return e == nil && filepath.IsAbs(name) && !strings.HasSuffix(name, " (deleted)") &&
		err == nil && p.checkImage(st) && switchStart(pid, vethLeaf(proc, "stat", 4096)) == p.Born
}

// Current includes the independently pinned content digest. A matching
// executable alone does not establish that a process holds custody.
func (p CustodyPeer) Current() bool {
	if !p.live() {
		return false
	}
	f, err := os.Open(p.executable())
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !p.checkImage(st) {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, st.Size()+1))
	return err == nil && n == st.Size() && [32]byte(h.Sum(nil)) == p.SHA256 && p.live()
}

// CustodyLink owns one already-connected, private, nonblocking Unix packet
// connection. No listener, dialer, path selection, reconnect or key import.
// Copying a link never duplicates its in-flight or poisoned state.
type CustodyLink struct{ state *custodyConnection }
type custodyConnection struct {
	conn         *net.UnixConn
	peer         CustodyPeer
	busy, closed atomic.Bool
}

// NewCustodyLink takes ownership (also on error). SO_PASSCRED must already
// be set on both endpoints before any traffic. SO_PEERCRED must identify
// the actual peer. Inherited socketpairs created by a broker do not qualify.
func NewCustodyLink(c *net.UnixConn, peer CustodyPeer) (*CustodyLink, error) {
	if c == nil {
		return nil, ErrPending
	}
	l := &CustodyLink{&custodyConnection{conn: c, peer: peer}}
	if !l.Current() || !peer.Current() || !l.Current() {
		l.Close()
		return nil, ErrPending
	}
	return l, nil
}

func (l *CustodyLink) Peer() CustodyPeer {
	if l == nil || l.state == nil {
		return CustodyPeer{}
	}
	return l.state.peer
}

func (l *CustodyLink) Close() {
	if l != nil && l.state != nil && !l.state.closed.Swap(true) && l.state.conn != nil {
		_ = l.state.conn.Close()
	}
}

func (l *CustodyLink) Current() bool { return l.current(false) }

func (l *CustodyLink) current(empty bool) bool {
	if l == nil || l.state == nil || l.state.closed.Load() || l.state.conn == nil ||
		l.Peer().Cred.Pid == int32(os.Getpid()) || !l.Peer().live() {
		return false
	}
	raw, err := l.state.conn.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		descriptor, _, e := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
		flags, _, f := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFL, 0)
		if fd < 3 || e != 0 || f != 0 || descriptor&syscall.FD_CLOEXEC == 0 || flags&syscall.O_NONBLOCK == 0 {
			return
		}
		for _, option := range [][2]int{{syscall.SO_TYPE, syscall.SOCK_SEQPACKET}, {syscall.SO_DOMAIN, syscall.AF_UNIX},
			{syscall.SO_ACCEPTCONN, 0}, {syscall.SO_PASSCRED, 1}} {
			v, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, option[0])
			if err != nil || v != option[1] {
				return
			}
		}
		// Do not trigger Linux auto-bind when writing with SO_PASSCRED.
		// Neither pathname is used for lookup or as a trust anchor.
		for _, address := range []func(int) (syscall.Sockaddr, error){syscall.Getsockname, syscall.Getpeername} {
			raw, err := address(int(fd))
			name, unix := raw.(*syscall.SockaddrUnix)
			if err != nil || !unix || !filepath.IsAbs(name.Name) {
				return
			}
		}
		cred, ce := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		ok = ce == nil && cred != nil && *cred == l.Peer().Cred && (!empty || vethQueueEmpty(int(fd)))
	})
	return err == nil && ok && !l.state.closed.Load()
}

// ReadMsgUnix uses MSG_CMSG_CLOEXEC on Linux. Cap ancillary space to one
// credentials message; discard descriptors even on a rejected datagram.
func custodySender(oob []byte, flags int, want syscall.Ucred) bool {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	for _, m := range msgs {
		if m.Header.Level == syscall.SOL_SOCKET && m.Header.Type == syscall.SCM_RIGHTS && len(m.Data)%4 == 0 {
			rights, _ := syscall.ParseUnixRights(&m)
			for _, fd := range rights {
				_ = syscall.Close(fd)
			}
		}
	}
	if want.Pid <= 1 || err != nil || flags&^syscall.MSG_CMSG_CLOEXEC != 0 || len(msgs) != 1 ||
		len(oob) != syscall.CmsgSpace(syscall.SizeofUcred) || len(msgs[0].Data) != syscall.SizeofUcred {
		return false
	}
	got, err := syscall.ParseUnixCredentials(&msgs[0])
	return err == nil && got != nil && *got == want
}

func (l *CustodyLink) receive(ctx context.Context, data []byte) bool {
	oob := make([]byte, syscall.CmsgSpace(syscall.SizeofUcred))
	n, m, flags, _, err := l.state.conn.ReadMsgUnix(data, oob)
	return m >= 0 && m <= len(oob) && custodySender(oob[:m], flags, l.Peer().Cred) && err == nil && n == len(data) && l.current(true) && ctx.Err() == nil
}

func (l *CustodyLink) send(ctx context.Context, data []byte) bool {
	if !l.current(true) || ctx.Err() != nil {
		return false
	}
	n, m, err := l.state.conn.WriteMsgUnix(data, nil, nil)
	return err == nil && n == len(data) && m == 0 && ctx.Err() == nil
}

// No pipelining. A missing reply, extra packet, changed sender, cancellation
// or malformed frame closes the connection permanently.
func (l *CustodyLink) once(parent context.Context, op func(context.Context) bool) error {
	return l.turn(parent, 2*time.Second, op)
}

// The two pre-watch human decisions can need longer than a custody proof.
// No custody, witness or armed transaction uses the longer wait.
func (l *CustodyLink) turn(parent context.Context, budget time.Duration, op func(context.Context) bool) error {
	if budget <= 0 || budget > 90*time.Second || parent == nil || parent.Err() != nil || !l.Current() || !l.state.busy.CompareAndSwap(false, true) {
		l.Close()
		return ErrPending
	}
	defer l.state.busy.Store(false)
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	deadline, _ := ctx.Deadline()
	stop := context.AfterFunc(ctx, l.Close)
	ok := l.state.conn.SetDeadline(deadline) == nil && ctx.Err() == nil && op(ctx)
	if !stop() || !ok || !l.Current() || ctx.Err() != nil || !time.Now().Before(deadline) {
		l.Close()
		return ErrPending
	}
	return nil
}

// Answer handles exactly one request on an independently admitted channel.
// The authority must check its own live custody, role, approved round and
// nonce history inside decide. This code neither owns nor selects a key.
func (l *CustodyLink) Answer(ctx context.Context, decide func(context.Context, VethCustodyQuestion) ([ed25519.SignatureSize]byte, error)) error {
	return l.once(ctx, func(call context.Context) bool {
		var raw [VethCustodyFrameSize]byte
		if decide == nil || !l.receive(call, raw[:]) {
			return false
		}
		q, err := DecodeVethCustodyQuestion(raw[:])
		if err != nil || q.PID != int(l.Peer().Cred.Pid) {
			return false
		}
		short, cancel := context.WithDeadline(call, q.Until)
		defer cancel()
		if short.Err() != nil {
			return false
		}
		deadline, _ := short.Deadline()
		if l.state.conn.SetWriteDeadline(deadline) != nil {
			return false
		}
		sig, err := decide(short, q)
		return err == nil && sig != [ed25519.SignatureSize]byte{} && q.validFrame() && l.send(short, sig[:])
	})
}
