package lxcnic

import (
	"context"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
)

type nativeLane struct {
	Actor   NativeAuthority
	Worker  writeRole
	Custody bool
}

// This order matters: each worker authenticates both custody channels
// before asking an authority to admit it. No file or socket can be used
// for more than one purpose.
var nativeLanes = [...]nativeLane{
	{NativeOwner, supervisorWithdraw, true},
	{NativeGuardian, supervisorWithdraw, true},
	{NativeGuardian, supervisorWithdraw, false},
	{NativeReviewer, supervisorWithdraw, false},
	{NativeApprover, supervisorWithdraw, false},
	{NativeOwner, controllerInsert, true},
	{NativeGuardian, controllerInsert, true},
	{NativeOwner, controllerInsert, false},
}

func (l nativeLane) path(p NativePermit, server bool) string {
	name := "worker"
	if server {
		name = "service"
	}
	if l.Custody {
		name += "-custody"
	}
	return p.directory() + "/" + name + "-" + strconv.Itoa(int(l.Actor)) + "-" + strconv.Itoa(int(l.Worker))
}

func (l nativeLane) ready(p NativePermit, worker CustodyPeer) [32]byte {
	return digest(struct {
		Domain string
		Permit NativePermit
		Lane   nativeLane
		Worker CustodyPeer
	}{"fnos-ovs-private-channel/v1", p, l, worker})
}

func nativeCredentials(_, _ string, c syscall.RawConn) error {
	var status error
	err := c.Control(func(fd uintptr) {
		status = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1)
	})
	if err != nil {
		return err
	}
	return status
}

func nativeSocket(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode().Type() == os.ModeSocket && st.Mode().Perm()&0022 == 0 &&
		st.Sys().(*syscall.Stat_t).Uid == 0 && st.Sys().(*syscall.Stat_t).Nlink == 1
}

// Opened by the actual worker, not inherited, passed by another process,
// or shared with a broker. SO_PEERCRED reflects the original connect/listen
// credentials. Neither endpoint sends a challenge until it sees the
// authenticated readiness frame, so the server can finish credential setup.
func (l nativeLane) dial(ctx context.Context, p NativePermit, worker CustodyPeer) (*CustodyLink, error) {
	server, client := l.path(p, true), l.path(p, false)
	if !p.directories() || !nativeSocket(server) || worker.Cred.Pid != int32(os.Getpid()) ||
		!worker.Current() || !p.Authorities[l.Actor].Current() {
		return nil, ErrNoLabProvider
	}
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	d := net.Dialer{LocalAddr: &net.UnixAddr{Name: client, Net: "unixpacket"}, Control: nativeCredentials}
	c, err := d.DialContext(short, "unixpacket", server)
	if err != nil {
		return nil, ErrNoLabProvider
	}
	conn, ok := c.(*net.UnixConn)
	if !ok || !p.directories() || !nativeSocket(client) || conn.LocalAddr().String() != client ||
		conn.RemoteAddr().String() != server {
		c.Close()
		return nil, ErrNoLabProvider
	}
	link, err := NewCustodyLink(conn, p.Authorities[l.Actor])
	if err != nil {
		return nil, ErrNoLabProvider
	}
	var got [32]byte
	if link.once(short, func(c context.Context) bool {
		return link.receive(c, got[:]) && got == l.ready(p, worker)
	}) != nil {
		return nil, ErrNoLabProvider
	}
	return link, nil
}

type nativeSlot struct {
	lane     nativeLane
	listener *net.UnixListener
	link     *CustodyLink
}

func (s *nativeSlot) close() {
	if s.listener != nil {
		_ = s.listener.Close()
		s.listener = nil
	}
	s.link.Close()
}

type nativeServer struct {
	permit NativePermit
	actor  NativeAuthority
	state  nativeDecisionState
	child  CustodyPeer
	decide NativeDecider
	// attach and answer run serially, including requests from distinct
	// workers. No private descriptor or signer leaves the authority.
	attach func(context.Context, writeRole, *CustodyLink) error
	answer func(context.Context, *CustodyLink) error
}

func (s *nativeServer) resolveChild() bool {
	p := s.permit.Proposal
	child, err := nativeChild(p.Supervisor)
	if err != nil || s.child != (CustodyPeer{}) && s.child != child {
		return false
	}
	for _, actor := range s.permit.Authorities {
		if actor.Cred.Pid == child.Cred.Pid {
			return false
		}
	}
	// Do not accept a controller before a durable same-round claim.
	state, err := readVethOVSTransfer(rootOperatorScope().catalog, p.Assignment.Transfer)
	if err != nil || state.Claim != (vethOVSClaim{vethOVSClaimSchema, p.Assignment.Transfer.Digest,
		s.state.session.id, digest(p.Assignment.Generation), p.Supervisor.Cred.Pid, p.Supervisor.Born, p.Assignment.Until}) {
		return false
	}
	s.child = child
	return true
}

func nativeEpoll(ep, index int, conn syscall.Conn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		event := syscall.EpollEvent{Events: syscall.EPOLLIN | syscall.EPOLLRDHUP, Fd: int32(index)}
		ok = syscall.EpollCtl(ep, syscall.EPOLL_CTL_ADD, int(fd), &event) == nil
	})
	return err == nil && ok
}

func (s *nativeServer) accept(ctx context.Context, slot *nativeSlot) error {
	lane := slot.lane
	worker := s.permit.Proposal.Supervisor
	if lane.Worker == controllerInsert {
		if !s.resolveChild() {
			return ErrPending
		}
		worker = s.child
	}
	// Resolve the permitted process BEFORE accepting this connection.
	// Neither the client's address nor SO_PEERCRED selects that identity.
	server, client := lane.path(s.permit, true), lane.path(s.permit, false)
	if !worker.Current() || !s.permit.directories() || !nativeSocket(server) || !nativeSocket(client) ||
		slot.listener.SetDeadline(time.Now().Add(2*time.Second)) != nil {
		return ErrPending
	}
	conn, err := slot.listener.AcceptUnix()
	_ = slot.listener.Close()
	slot.listener = nil
	if err != nil {
		return ErrPending
	}
	raw, e := conn.SyscallConn()
	if e != nil || nativeCredentials("", "", raw) != nil || conn.LocalAddr().String() != server ||
		conn.RemoteAddr().String() != client || !s.permit.directories() {
		conn.Close()
		return ErrPending
	}
	link, err := NewCustodyLink(conn, worker)
	if err != nil {
		return ErrPending
	}
	slot.link = link
	if lane.Custody && s.attach(ctx, lane.Worker, link) != nil {
		return ErrPending
	}
	h := lane.ready(s.permit, worker)
	return link.once(ctx, func(c context.Context) bool { return link.send(c, h[:]) })
}

// One event loop per service. Never call Answer while idle: that would
// expire a custody lane during the much longer human review. A controller
// exit retires its channels permanently without revoking the supervisor's
// independently admitted path. No EOF is a successful exit receipt.
func (s *nativeServer) serve(ctx context.Context, g NativeGrant, ready func() error) error {
	if ctx == nil || ctx.Err() != nil || ready == nil || s.actor >= labKeyCount || s.decide == nil ||
		s.actor <= NativeGuardian && (s.answer == nil || s.attach == nil) ||
		g.Permit.Authorities[s.actor].Cred.Pid != int32(os.Getpid()) {
		return ErrNoLabProvider
	}
	keys, id, _, err := g.Verify()
	if err != nil || !g.Permit.directories() {
		return ErrNoLabProvider
	}
	s.permit = g.Permit
	a := s.permit.Proposal.Assignment
	ctx, stop := context.WithTimeout(ctx, time.Until(a.Until))
	defer stop()
	s.state.actor = s.actor
	s.state.permit = s.permit
	s.state.used = make(custodyNonces)
	s.state.session.assignment = a
	s.state.session.pins = keys
	s.state.session.id = id
	s.state.session.role = supervisorWithdraw
	if s.actor == NativeOwner {
		s.state.session.role = controllerInsert
	}
	ep, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return ErrPrivate
	}
	defer syscall.Close(ep)
	var slots [len(nativeLanes)]nativeSlot
	for i, lane := range nativeLanes {
		if lane.Actor != s.actor {
			continue
		}
		name := lane.path(s.permit, true)
		lc := net.ListenConfig{Control: nativeCredentials}
		listener, e := lc.Listen(ctx, "unixpacket", name)
		if e != nil {
			return ErrPrivate
		}
		u, ok := listener.(*net.UnixListener)
		if !ok {
			listener.Close()
			return ErrPrivate
		}
		u.SetUnlinkOnClose(false)
		slots[i] = nativeSlot{lane: lane, listener: u}
		defer slots[i].close()
		if !nativeSocket(name) || !s.permit.directories() || !nativeEpoll(ep, i, u) {
			return ErrPrivate
		}
	}
	if ctx.Err() != nil || ready() != nil {
		return ErrPending
	}
	var events [len(nativeLanes)]syscall.EpollEvent
	for ctx.Err() == nil && time.Now().Before(a.Until) {
		n, e := syscall.EpollWait(ep, events[:], 100)
		if e == syscall.EINTR {
			continue
		}
		if e != nil {
			return ErrPending
		}
		for _, event := range events[:n] {
			if event.Fd < 0 || int(event.Fd) >= len(slots) || ctx.Err() != nil {
				return ErrPending
			}
			slot := &slots[event.Fd]
			if event.Events&(syscall.EPOLLRDHUP|syscall.EPOLLHUP|syscall.EPOLLERR) != 0 {
				if slot.link != nil && slot.lane.Worker == controllerInsert {
					slot.close()
					continue
				}
				return ErrPending
			}
			if !s.permit.live() || !s.permit.directories() || !s.permit.Authorities[s.actor].live() {
				return ErrPending
			}
			if slot.listener != nil {
				if s.accept(ctx, slot) != nil || !nativeEpoll(ep, int(event.Fd), slot.link.state.conn) {
					return ErrPending
				}
			} else if slot.link == nil {
				return ErrPending
			} else if slot.lane.Custody {
				if s.answer(ctx, slot.link) != nil {
					return ErrPending
				}
			} else if s.decision(ctx, slot.link) != nil {
				return ErrPending
			}
		}
	}
	return ErrPending
}

// The owner and guardian have additional, non-substitutable liveness
// checks. A reviewer cannot join either custody or witness lane.
func ServeNativeReview(ctx context.Context, g NativeGrant, actor NativeAuthority, decide NativeDecider, ready func() error) error {
	if actor != NativeReviewer && actor != NativeApprover {
		return ErrNoLabProvider
	}
	return (&nativeServer{actor: actor, decide: decide}).serve(ctx, g, ready)
}

// Bind an already armed independent guardian. Embedded bindings in
// ovscontain supply all three callbacks under the original guard.
func ServeNativeGuardian(ctx context.Context, g NativeGrant, addChild func(CustodyPeer) error,
	answer func(context.Context, *CustodyLink) error, decide NativeDecider, ready func() error) error {
	if addChild == nil {
		return ErrNoLabProvider
	}
	s := &nativeServer{actor: NativeGuardian, answer: answer, decide: decide}
	s.attach = func(_ context.Context, role writeRole, l *CustodyLink) error {
		if role == controllerInsert {
			return addChild(l.Peer())
		}
		return nil
	}
	return s.serve(ctx, g, ready)
}
