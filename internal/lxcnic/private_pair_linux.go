package lxcnic

import (
	"context"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

// A separate, supervised local-console operation. No process runs
// OVS, loads configuration or acquires a production activation capability.
// PrivatePairChild is a re-exec discriminator, not an enrollment option.
const PrivatePairChild = "--fnos-private-pair-child-v2"

func privatePairCmd(ctx context.Context, link *os.File, pidfd *int) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/proc/self/exe", PrivatePairChild)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{link}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWNET, PidFD: pidfd, Pdeathsig: syscall.SIGKILL,
	}
	return cmd
}

// The two endpoints are created by the original parent. SO_PEERCRED is
// therefore that parent's identity, NOT the child's. The child must also
// supply its actual kernel SCM_CREDENTIALS on both descriptor handoffs.
// Never use this local socketpair in the independent v1 custody protocol.
func privatePairConn(ctx context.Context, f *os.File, supervisor int) *net.UnixConn {
	deadline, ok := ctx.Deadline()
	if !ok || supervisor <= 1 || !vethControl(f, func(fd uintptr) bool {
		opt := func(k int, want int) bool {
			v, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, k)
			return err == nil && v == want
		}
		cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		return err == nil && cred != nil && *cred == (syscall.Ucred{Pid: int32(supervisor)}) &&
			opt(syscall.SO_DOMAIN, syscall.AF_UNIX) && opt(syscall.SO_TYPE, syscall.SOCK_SEQPACKET) &&
			opt(syscall.SO_PASSCRED, 1) && opt(syscall.SO_ACCEPTCONN, 0)
	}) {
		return nil
	}
	c, err := net.FileConn(f)
	if err != nil {
		return nil
	}
	u, ok := c.(*net.UnixConn)
	if !ok || u.SetDeadline(deadline) != nil {
		c.Close()
		return nil
	}
	return u
}

func privateSendFiles(c *net.UnixConn, data [32]byte, files [2]*os.File) bool {
	return vethControl(files[0], func(a uintptr) bool {
		return vethControl(files[1], func(b uintptr) bool {
			if a <= 2 || b <= 2 || a == b {
				return false
			}
			oob := syscall.UnixRights(int(a), int(b))
			n, m, err := c.WriteMsgUnix(data[:], oob, nil)
			return err == nil && n == len(data) && m == len(oob)
		})
	})
}

func privateRecvFiles(c *net.UnixConn, pid int) ([2]*os.File, [32]byte, bool) {
	var tag [32]byte
	oob := make([]byte, birthControlSize())
	n, m, flags, _, err := c.ReadMsgUnix(tag[:], oob)
	if m < 0 || m > len(oob) {
		return [2]*os.File{}, [32]byte{}, false
	}
	files, ok := birthRights(oob[:m], flags, syscall.Ucred{Pid: int32(pid)})
	if !ok || err != nil || n != len(tag) {
		closePrivateFiles(files)
		return [2]*os.File{}, [32]byte{}, false
	}
	return files, tag, true
}

func privateSignal(c *net.UnixConn, value [32]byte) bool {
	n, m, err := c.WriteMsgUnix(value[:], nil, nil)
	return err == nil && n == len(value) && m == 0
}

func privateReadSignal(c *net.UnixConn, parent int) ([32]byte, bool) {
	var value [32]byte
	oob := make([]byte, syscall.CmsgSpace(syscall.SizeofUcred))
	n, m, flags, _, err := c.ReadMsgUnix(value[:], oob)
	return value, m >= 0 && m <= len(oob) && custodySender(oob[:m], flags, syscall.Ucred{Pid: int32(parent)}) &&
		err == nil && n == len(value) && value != [32]byte{}
}

// These tags bind the two handoffs and final stop to one local child
// and one challenge. They are deliberately not signatures or receipts.
func (s privateSpace) tag(stage string, n privatePairNonce, files [2]*os.File) [32]byte {
	return digest(struct {
		Version              string
		Child                int
		Host, Net, Directory vethNode
		Nonce                privatePairNonce
		Objects              [2]vethNode
	}{"fnos-lxc-private-pair/v2/" + stage, s.pid, s.host, s.net, s.directory, n,
		[2]vethNode{vethHeld(files[0], os.ModeDir, privateSysfs), vethHeld(files[1], os.ModeDir, privateSysfs)}})
}

// The supervisor never enters its child's network namespace or receives a
// route socket. It independently checks the initial namespace and the two
// original directory descriptors the child retains during the exchange.
func supervisePrivate(ctx context.Context, c *net.UnixConn, child int, management *localManagementConsole, move bool) bool {
	space, start, ok := privateRecvFiles(c, child)
	if !ok {
		return false
	}
	defer closePrivateFiles(space)
	s := privateSpaceFrom(child, space)
	var nonce privatePairNonce
	if start != s.tag("new", nonce, [2]*os.File{}) || !s.inventory(false) || !s.host.same("/proc/thread-self/ns/net") ||
		!management.current(ctx) {
		return false
	}
	if _, err := rand.Read(nonce[:]); err != nil || nonce == (privatePairNonce{}) || !privateSignal(c, nonce) {
		return false
	}
	pair, proof, ok := privateRecvFiles(c, child)
	if !ok {
		return false
	}
	defer closePrivateFiles(pair)
	if proof != s.tag("pair", nonce, pair) || !s.intact(nonce, pair) || !management.current(ctx) ||
		!s.host.same("/proc/thread-self/ns/net") || ctx.Err() != nil {
		return false
	}
	if move {
		return s.superviseMove(ctx, c, management, nonce, pair)
	}
	return privateSignal(c, s.tag("close", nonce, pair))
}

// RunPrivatePair can only start a freshly cloned network namespace. There
// is no "use current" mode, target interface, target PID, OVS operation or
// fallback when CLONE_NEWNET or the detached sysfs API is unavailable.
func RunPrivatePair(parent context.Context) error {
	return runPrivateSession(parent, false)
}

// RunPrivateMove is a separate explicit consent for moving one private
// endpoint into a second, freshly cloned, otherwise empty namespace.
func RunPrivateMove(parent context.Context) error {
	return runPrivateSession(parent, true)
}

func runPrivateSession(parent context.Context, move bool) error {
	if parent == nil || parent.Err() != nil {
		return ErrReview
	}
	ctx, stop := context.WithTimeout(parent, 8*time.Second)
	defer stop()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	m, err := pinLocalManagement(ctx)
	if err != nil {
		return ErrReview
	}
	defer m.close()
	if !sameManagementNamespace("net") || !privateDriverPresent() {
		return ErrReview
	}
	role := PrivatePairChild
	if move {
		role = PrivateMoveSource
	}
	err = runPrivateProcess(ctx, m, role, func(c *net.UnixConn, pid int) bool {
		return supervisePrivate(ctx, c, pid, m, move)
	})
	if err != nil || !sameManagementNamespace("net") {
		return ErrPending
	}
	return nil
}

func runPrivateProcess(parent context.Context, m *localManagementConsole, role string,
	run func(*net.UnixConn, int) bool) error {
	if role != PrivatePairChild && role != PrivateMoveSource && role != PrivateMoveDestination ||
		parent == nil || parent.Err() != nil || run == nil || !m.current(parent) {
		return ErrReview
	}
	ctx, stop := context.WithCancel(parent)
	defer stop()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return ErrPrivate
	}
	links := [2]*os.File{os.NewFile(uintptr(fds[0]), "private-supervisor"), os.NewFile(uintptr(fds[1]), "private-child")}
	defer closePrivateFiles(links)
	for _, fd := range fds {
		if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1) != nil {
			return ErrPrivate
		}
	}
	conn := privatePairConn(ctx, links[0], os.Getpid())
	if conn == nil {
		return ErrPrivate
	}
	defer conn.Close()
	pidfd := -1
	cmd := privatePairCmd(ctx, links[1], &pidfd)
	cmd.Args[1] = role
	if !m.current(ctx) || cmd.Start() != nil {
		return ErrPrivate
	}
	links[1].Close()
	if pidfd >= 0 {
		defer syscall.Close(pidfd)
	}
	onCancel := context.AfterFunc(ctx, func() { conn.Close() })
	ok := pidfd >= 3 && run(conn, cmd.Process.Pid)
	onCancel()
	conn.Close()
	if !ok {
		stop()
	}
	if err := cmd.Wait(); err != nil || !ok || ctx.Err() != nil || !m.current(ctx) {
		return ErrPending
	}
	return nil
}

// RunPrivatePairChild has no standalone mode. Before the private sysfs
// is obtained, it checks the parent executable, local console, inherited
// socket and disjoint namespaces. Only the fresh per-process namespace
// is used. No signable v1 birth event is emitted.
func RunPrivatePairChild(parent context.Context) error {
	return RunPrivateChild(parent, PrivatePairChild)
}

// RunPrivateChild accepts only one of three fixed, private re-exec roles.
func RunPrivateChild(parent context.Context, role string) error {
	if role != PrivatePairChild && role != PrivateMoveSource && role != PrivateMoveDestination {
		return ErrReview
	}
	if parent == nil || parent.Err() != nil {
		return ErrReview
	}
	ctx, stop := context.WithTimeout(parent, 6*time.Second)
	defer stop()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ppid := os.Getppid()
	if ppid <= 1 || !rootOperatorScope().local(ppid) {
		return ErrReview
	}
	m, err := pinLocalManagement(ctx)
	if err != nil {
		return ErrReview
	}
	defer m.close()
	syscall.CloseOnExec(3)
	f := os.NewFile(3, "private-pair-channel")
	c := privatePairConn(ctx, f, ppid)
	f.Close()
	if c == nil {
		return ErrReview
	}
	defer c.Close()
	ns, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return ErrPrivate
	}
	defer ns.Close()
	id := vethHeld(ns, 0, privateNSFS)
	if !id.valid() || !id.same("/proc/self/ns/net") || id.same("/proc/1/ns/net") ||
		id.same("/proc/"+strconv.Itoa(ppid)+"/ns/net") || !privateDriverPresent() {
		return ErrReview
	}
	dir := privateNetDirectory()
	if dir == nil {
		return ErrPrivate
	}
	defer dir.Close()
	files := [2]*os.File{ns, dir}
	s := privateSpaceFrom(os.Getpid(), files)
	if role == PrivateMoveDestination {
		return s.observeMovement(ctx, c, m, ppid, files)
	}
	if !s.creator(ctx) || !s.inventory(false) || !privateSendFiles(c, s.tag("new", privatePairNonce{}, [2]*os.File{}), files) {
		return ErrPrivate
	}
	nonce, ok := privateReadSignal(c, ppid)
	if !ok || !m.current(ctx) || !rootOperatorScope().local(ppid) {
		return ErrReview
	}
	pair, ok := s.create(ctx, nonce)
	if !ok {
		return ErrPending
	}
	defer closePrivateFiles(pair)
	if !s.intact(nonce, pair) || !privateSendFiles(c, s.tag("pair", nonce, pair), pair) {
		return ErrPending
	}
	if role == PrivateMoveSource {
		return s.moveToChild(ctx, c, m, ppid, nonce, pair)
	}
	ack, ok := privateReadSignal(c, ppid)
	if !ok || ack != s.tag("close", nonce, pair) || !s.intact(nonce, pair) ||
		!s.creator(ctx) || !rootOperatorScope().local(ppid) || !m.current(ctx) {
		return ErrPending
	}
	return nil
}
