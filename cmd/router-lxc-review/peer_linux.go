package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/lxcreview"
	"fnos-router/internal/offlinerequest"
)

// The administrator supplies the expected package UID/GID, currently
// running manager PID and independently verified binary digest. Pin its
// birth time before announcing a ticket; PID or argv alone is insufficient.
type managerRef struct {
	pid      int32
	uid, gid uint32
	digest   [32]byte
	birth    string
	binary   os.FileInfo
}

func (m managerRef) proc(name string) string { return fmt.Sprintf("/proc/%d/%s", m.pid, name) }

// Keep even a long supplementary-group list bounded. Only fixed kernel
// status/stat files are read, never the environment or command line.
func procRecord(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if len(b) > limit {
		return nil, offlinerequest.ErrUnavailable
	}
	return b, err
}

func (m managerRef) born() string {
	b, err := procRecord(m.proc("stat"))
	if err != nil {
		return ""
	}
	i := strings.LastIndexByte(string(b), ')')
	if i < 0 || !strings.HasPrefix(string(b), strconv.Itoa(int(m.pid))+" (") {
		return ""
	}
	fields := strings.Fields(string(b[i+1:]))
	if len(fields) < 20 || fields[0] == "Z" {
		return ""
	}
	if born, err := strconv.ParseUint(fields[19], 10, 64); err != nil || born == 0 {
		return ""
	}
	return fields[19]
}
func (m *managerRef) pinManager() bool {
	m.birth = m.born()
	var err error
	m.binary, err = os.Stat(m.proc("exe"))
	return err == nil && m.matches()
}

func (m managerRef) matches() bool {
	if m.pid <= 1 || m.uid == 0 || m.gid == 0 || m.birth == "" || m.birth != m.born() {
		return false
	}
	status, err := procRecord(m.proc("status"))
	if err != nil || lxcreview.PackageAccount(string(status), m.uid, m.gid) != lxcreview.ReviewAccount {
		return false
	}
	// Read the kernel's executable handle, never a path supplied by the
	// application. A deleted or replaced manager needs an independent review.
	name, err := os.Readlink(m.proc("exe"))
	if err != nil || filepath.Base(name) != "router-manager" {
		return false
	}
	f, err := os.Open(m.proc("exe"))
	if err != nil {
		return false
	}
	defer f.Close()
	return matchesImage(f, m.binary, m.digest) && m.born() == m.birth
}

// Hash only the bounded, already-open kernel executable. Both the
// manager and the operator diagnostic use exactly this comparison.
func matchesImage(f *os.File, binary os.FileInfo, digest [32]byte) bool {
	st, err := f.Stat()
	const limit = 128 << 20
	if err != nil || binary == nil || !os.SameFile(st, binary) || !st.Mode().IsRegular() || st.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) != 0 ||
		st.Size() <= 0 || st.Size() > limit {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	return err == nil && n == st.Size() && [32]byte(h.Sum(nil)) == digest
}
func (m managerRef) peer(c *net.UnixConn) bool {
	u, err := lxcreview.Peer(c)
	return err == nil && u.Pid == m.pid && u.Uid == m.uid && u.Gid == m.gid && m.matches()
}

func trustedDir(path string, owner uint32, private bool) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return false
	}
	for path != "/" {
		var d syscall.Stat_t
		if syscall.Lstat(path, &d) != nil || d.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
			d.Uid != owner || d.Mode&0022 != 0 || (private && d.Mode != syscall.S_IFDIR|0700) {
			return false
		}
		private = false
		path = filepath.Dir(path)
	}
	return true
}

func (m managerRef) listen() (*net.UnixListener, error) {
	if !trustedDir("/run", 0, false) || !m.matches() {
		return nil, offlinerequest.ErrUnavailable
	}
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: lxcreview.Socket, Net: "unixpacket"})
	if err != nil {
		return nil, offlinerequest.ErrUnavailable
	}
	// umask 077 was set at process entry. Never change an existing socket.
	if os.Lchown(lxcreview.Socket, 0, int(m.gid)) != nil || os.Chmod(lxcreview.Socket, 0660) != nil {
		l.Close()
		return nil, offlinerequest.ErrUnavailable
	}
	return l, nil
}

// One accept, one packet. A disconnect, cancellation, second packet or
// expired review aborts the local console; a started write is never retried.
func exchange(ctx context.Context, l *net.UnixListener, deadline time.Time, check func(*net.UnixConn) bool,
	handle func(context.Context, []byte) ([]byte, error)) error {
	defer l.Close()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	if l.SetDeadline(deadline) != nil {
		return offlinerequest.ErrUnavailable
	}
	c, err := l.AcceptUnix()
	if err != nil {
		return offlinerequest.ErrUnavailable
	}
	defer c.Close()
	cancelIO := context.AfterFunc(ctx, func() { c.Close() })
	defer cancelIO()
	if !check(c) || c.SetReadDeadline(minTime(deadline, time.Now().Add(3*time.Second))) != nil {
		return offlinerequest.ErrUnavailable
	}
	raw, err := lxcreview.Packet(c, offlinerequest.MaxBytes)
	// Closing the listener after receiving (not on accept) allows the
	// manager to verify the same socket inode before sending the packet.
	l.Close()
	until, ok := ctx.Deadline()
	if err != nil || !ok || c.SetDeadline(until) != nil || !check(c) || ctx.Err() != nil {
		return offlinerequest.ErrUnavailable
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		var extra [1]byte
		_, _ = c.Read(extra[:])
		cancel()
	}()
	reply, err := handle(ctx, raw)
	if err != nil {
		return err
	}
	if len(reply) == 0 || len(reply) > lxcreview.MaxReceipt || ctx.Err() != nil {
		return lxcreview.ErrUnknown
	}
	n, err := c.Write(reply)
	if err != nil || n != len(reply) {
		return lxcreview.ErrUnknown
	}
	return nil
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
