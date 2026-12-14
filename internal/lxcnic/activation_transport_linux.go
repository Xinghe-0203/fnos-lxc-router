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

func readLocalSwitch(ctx context.Context, p AccessPin) ([32]byte, error) {
	var none [32]byte
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return none, ErrActivationTopology
	}
	id := hex.EncodeToString(nonce[:])
	query, err := selectOnly(p, id)
	if err != nil || ctx.Err() != nil {
		return none, ErrActivationTopology
	}
	pinned, err := socketFile()
	if err != nil {
		return none, ErrActivationTopology
	}
	// Fixed local socket only. No TCP, manager connection, subscription,
	// shell, locks, OVSDB writes, initialization or fallback.
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", activationSocket)
	if err != nil {
		return none, ErrActivationTopology
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	c, ok := conn.(*net.UnixConn)
	if !ok || c.SetDeadline(deadline) != nil {
		return none, ErrActivationTopology
	}
	pid, err := databasePeer(c)
	ready, e := socketFile()
	if err != nil || e != nil || !os.SameFile(pinned, ready) || ctx.Err() != nil {
		return none, ErrActivationTopology
	}
	n, err := c.Write(query)
	if err != nil || n != len(query) {
		return none, ErrActivationTopology
	}
	state, err := readSwitchReply(c, id, p)
	after, e := socketFile()
	if err != nil || e != nil || !os.SameFile(pinned, after) || ctx.Err() != nil {
		return none, ErrActivationTopology
	}
	raw := pinned.Sys().(*syscall.Stat_t)
	return digest(struct {
		State         switchState
		Device, Inode uint64
		PID           int32
	}{state, uint64(raw.Dev), raw.Ino, pid}), nil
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
