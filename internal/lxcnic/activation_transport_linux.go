package lxcnic

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const activationSocket = "/run/openvswitch/db.sock"

func socketFile() (os.FileInfo, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, ErrActivationTopology
	}
	for _, path := range []string{"/", "/run", "/run/openvswitch", activationSocket} {
		st, err := os.Lstat(path)
		if err != nil || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return nil, ErrActivationTopology
		}
		if path == activationSocket {
			if st.Mode()&os.ModeSocket == 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
				return nil, ErrActivationTopology
			}
			return st, nil
		}
		if !st.IsDir() {
			return nil, ErrActivationTopology
		}
	}
	return nil, ErrActivationTopology
}

func databasePeer(c *net.UnixConn) (int32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, ErrActivationTopology
	}
	var cred *syscall.Ucred
	var status error
	err = raw.Control(func(fd uintptr) {
		cred, status = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil || status != nil || cred == nil || cred.Uid != 0 || cred.Pid <= 1 {
		return 0, ErrActivationTopology
	}
	return cred.Pid, nil
}

// Recheck both the protected socket and the kernel-reported peer before
// writing and after reading. Inode numbers and a PID alone are reusable.
type switchFile struct {
	Device, Inode uint64
	Changed       syscall.Timespec
}

type switchEndpoint struct {
	Socket, Executable switchFile
	PID                int32
	Start, NetNS       uint64
}

func switchIdentity(st os.FileInfo) switchFile {
	s := st.Sys().(*syscall.Stat_t)
	return switchFile{uint64(s.Dev), s.Ino, s.Ctim}
}

func (p switchEndpoint) valid() bool {
	return p.PID > 1 && p.Start != 0 && p.NetNS != 0 && p.Socket.Inode != 0 && p.Executable.Inode != 0
}

func switchStart(pid int32, stat string) uint64 {
	end := strings.LastIndex(stat, ") ")
	if pid <= 1 || end < 0 || !strings.HasPrefix(stat, strconv.Itoa(int(pid))+" (") {
		return 0
	}
	fields := strings.Fields(stat[end+2:])
	if len(fields) < 20 || (fields[0] != "R" && fields[0] != "S" && fields[0] != "D") {
		return 0
	}
	n, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// This is a continuity check on a trusted host, not signature verification
// of the installed OVS package. Reject a replaced or deleted executable.
func switchProcess(pid int32) (switchFile, uint64, error) {
	dir := "/proc/" + strconv.Itoa(int(pid))
	birth := func() uint64 {
		b, err := os.ReadFile(dir + "/stat")
		if err != nil || len(b) > 4096 {
			return 0
		}
		return switchStart(pid, string(b))
	}
	start := birth()
	exe := dir + "/exe"
	path, err := os.Readlink(exe)
	if err != nil || !filepath.IsAbs(path) || filepath.Base(path) != "ovsdb-server" || start == 0 {
		return switchFile{}, 0, ErrActivationTopology
	}
	st, err := os.Stat(exe)
	named, e := os.Lstat(path)
	if err != nil || e != nil || !os.SameFile(st, named) || !st.Mode().IsRegular() ||
		st.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || birth() != start {
		return switchFile{}, 0, ErrActivationTopology
	}
	return switchIdentity(st), start, nil
}

type switchDial func(context.Context) (net.Conn, func() (switchEndpoint, error), error)

func openLocalSwitch(ctx context.Context) (net.Conn, func() (switchEndpoint, error), error) {
	pinned, err := socketFile()
	if err != nil || ctx.Err() != nil {
		return nil, nil, ErrActivationTopology
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", activationSocket)
	if err != nil {
		return nil, nil, ErrActivationTopology
	}
	c, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return nil, nil, ErrActivationTopology
	}
	return c, func() (switchEndpoint, error) {
		pid, err := databasePeer(c)
		if err != nil {
			return switchEndpoint{}, ErrActivationTopology
		}
		exe, born, err := switchProcess(pid)
		if err != nil {
			return switchEndpoint{}, ErrActivationTopology
		}
		// The cycle reader can run outside the original sample() call.
		// Recheck the narrow host-namespace assumption on every read.
		host, e1 := os.Stat("/proc/1/ns/net")
		local, e2 := os.Stat("/proc/thread-self/ns/net")
		remote, e3 := os.Stat("/proc/" + strconv.Itoa(int(pid)) + "/ns/net")
		st, e := socketFile()
		if e1 != nil || e2 != nil || e3 != nil || !os.SameFile(host, local) || !os.SameFile(host, remote) ||
			e != nil || switchIdentity(st) != switchIdentity(pinned) {
			return switchEndpoint{}, ErrActivationTopology
		}
		return switchEndpoint{switchIdentity(st), exe, pid, born, host.Sys().(*syscall.Stat_t).Ino}, nil
	}, nil
}

// Only the two fixed SELECT forms can reach Write. No caller supplies wire
// bytes, verb, table, columns, endpoint path, fallback or retry policy.
type switchSelection struct {
	preflight AccessPin
	id        string
	cycle     cycleSelection
}

func (open switchDial) read(ctx context.Context, q switchSelection, expected switchEndpoint) ([]byte, switchEndpoint, error) {
	var none switchEndpoint
	if ctx == nil || ctx.Err() != nil || open == nil {
		return nil, none, ErrActivationTopology
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var query []byte
	var err error
	if q.cycle == (cycleSelection{}) && expected == none {
		query, err = selectOnly(q.preflight, q.id)
	} else if q.preflight == (AccessPin{}) && q.id == "" && expected.valid() {
		query, err = q.cycle.encode()
	} else {
		return nil, none, ErrActivationTopology
	}
	if err != nil || ctx.Err() != nil {
		return nil, none, ErrActivationTopology
	}
	conn, peer, err := open(ctx)
	if conn == nil {
		return nil, none, ErrActivationTopology
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err != nil || peer == nil || conn.SetDeadline(deadline) != nil {
		return nil, none, ErrActivationTopology
	}
	before, err := peer()
	if err != nil || !before.valid() || (expected != none && before != expected) || ctx.Err() != nil {
		return nil, none, ErrActivationTopology
	}
	n, err := conn.Write(query)
	if err != nil || n != len(query) || ctx.Err() != nil {
		return nil, none, ErrActivationTopology
	}
	raw, err := readSwitchFrame(conn)
	after, e := peer()
	if err != nil || e != nil || before != after || ctx.Err() != nil {
		return nil, none, ErrActivationTopology
	}
	return raw, before, nil
}

type switchObservation struct {
	Pin      AccessPin
	State    switchState
	Endpoint switchEndpoint
}

func (open switchDial) preflight(ctx context.Context, p AccessPin) (switchObservation, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return switchObservation{}, ErrActivationTopology
	}
	id := hex.EncodeToString(nonce[:])
	raw, peer, err := open.read(ctx, switchSelection{preflight: p, id: id}, switchEndpoint{})
	if err != nil {
		return switchObservation{}, err
	}
	state, err := verifySwitch(raw, id, p)
	if err != nil || ctx.Err() != nil {
		return switchObservation{}, ErrActivationTopology
	}
	return switchObservation{p, state, peer}, nil
}

// A separate read-only adapter for an isolated controller/supervisor. It
// needs its own verified before-image; no published digest can substitute.
// The application does not start a cycle or supply a mutation transport.
func (open switchDial) observer(before switchObservation, intent portIntent) cycleReader {
	if open == nil || !intent.valid() || before.State != intent.Before || before.Pin != intent.Pin || !before.Endpoint.valid() {
		return nil
	}
	return func(ctx context.Context, q cycleSelection) ([]byte, error) {
		if q.intent != intent {
			return nil, ErrActivationTopology
		}
		if q.ready != nil {
			return open.readAfterCommit(ctx, q, before.Endpoint)
		}
		raw, _, err := open.read(ctx, switchSelection{cycle: q}, before.Endpoint)
		return raw, err
	}
}

func readLocalSwitch(ctx context.Context, p AccessPin) ([32]byte, error) {
	before, err := switchDial(openLocalSwitch).preflight(ctx, p)
	if err != nil {
		return [32]byte{}, err
	}
	return digest(before), nil
}

func kernelFields(m AccessMember, mtu int) map[string]string {
	return map[string]string{"ifindex": strconv.Itoa(m.IfIndex), "type": "1",
		"mtu": strconv.Itoa(mtu), "address": m.MAC, "carrier": "1", "operstate": "up"}
}
func kernelMatches(ctx context.Context, root *os.Root, m AccessMember, mtu int) bool {
	for path, value := range kernelFields(m, mtu) {
		if ctx.Err() != nil {
			return false
		}
		st, err := root.Lstat(path)
		if err != nil || !st.Mode().IsRegular() {
			return false
		}
		f, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return false
		}
		actual, statErr := f.Stat()
		b, readErr := io.ReadAll(io.LimitReader(f, 128))
		f.Close()
		if statErr != nil || readErr != nil || !os.SameFile(st, actual) || string(b) != value+"\n" {
			return false
		}
	}
	return ctx.Err() == nil
}

// Verify that both names identify the intended Linux interfaces rather than
// merely accepting the OVSDB row or a recycled integer. Reject bonds, virtual
// uplinks and namespace ambiguity in this limited lab profile.
func memberDirectory(m AccessMember, local bool) (string, error) {
	if !bridgePattern.MatchString(m.Name) || m.Name == "lo" || m.Name == "ovs-system" {
		return "", ErrActivationTopology
	}
	path, err := filepath.EvalSymlinks("/sys/class/net/" + m.Name)
	if err != nil || !strings.HasPrefix(path, "/sys/devices/") || !strings.HasSuffix(path, "/net/"+m.Name) {
		return "", ErrActivationTopology
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(path, &fs) != nil || uint32(fs.Type) != 0x62656572 {
		return "", ErrActivationTopology
	}
	if local {
		if path != "/sys/devices/virtual/net/"+m.Name {
			return "", ErrActivationTopology
		}
	} else {
		device, err := filepath.EvalSymlinks(path + "/device")
		if err != nil || strings.HasPrefix(path, "/sys/devices/virtual/") || !strings.HasPrefix(device, "/sys/devices/") ||
			strings.HasPrefix(device, "/sys/devices/virtual/") || device != filepath.Dir(filepath.Dir(path)) {
			return "", ErrActivationTopology
		}
	}
	return path, nil
}
func kernelMember(ctx context.Context, m AccessMember, mtu int, local bool) ([32]byte, error) {
	var none [32]byte
	path, err := memberDirectory(m, local)
	if err != nil {
		return none, err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return none, ErrActivationTopology
	}
	defer root.Close()
	st, err := root.Stat(".")
	if err != nil || !st.IsDir() || !kernelMatches(ctx, root, m, mtu) {
		return none, ErrActivationTopology
	}
	after, err := memberDirectory(m, local)
	if err != nil || after != path {
		return none, ErrActivationTopology
	}
	named, err := os.Lstat(path)
	if err != nil || !os.SameFile(st, named) {
		return none, ErrActivationTopology
	}
	raw := st.Sys().(*syscall.Stat_t)
	return digest(struct {
		Path          string
		Device, Inode uint64
	}{path, uint64(raw.Dev), raw.Ino}), nil
}

func (localActivationReader) sample(ctx context.Context, p AccessPin) ([32]byte, error) {
	var none [32]byte
	if !p.valid() || ctx.Err() != nil {
		return none, ErrActivationTopology
	}
	me, err := os.Stat("/proc/self/ns/net")
	init, e := os.Stat("/proc/1/ns/net")
	if err != nil || e != nil || !os.SameFile(me, init) {
		return none, ErrActivationTopology
	}
	db, err := readLocalSwitch(ctx, p)
	if err != nil {
		return none, err
	}
	local, err := kernelMember(ctx, p.Local, p.MTU, true)
	if err != nil {
		return none, err
	}
	up, err := kernelMember(ctx, p.Uplink, p.MTU, false)
	current, e := os.Stat("/proc/self/ns/net")
	if err != nil || e != nil || !os.SameFile(me, current) || ctx.Err() != nil {
		return none, ErrActivationTopology
	}
	return digest(struct {
		DB, Local, Up [32]byte
		NetNS         uint64
	}{db, local, up, me.Sys().(*syscall.Stat_t).Ino}), nil
}
