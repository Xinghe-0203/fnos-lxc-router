//go:build custodyfixture

package lxcnic

import (
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// Only local anonymous IPC with regular temporary directories. In
// particular this does not create a network namespace, link or route FD.
func TestPrivatePairLocalDescriptorCopies(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	check(t, err)
	var pair [2]*net.UnixConn
	for i, fd := range fds {
		check(t, syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1))
		f := os.NewFile(uintptr(fd), "test")
		conn, err := net.FileConn(f)
		check(t, f.Close())
		check(t, err)
		pair[i] = conn.(*net.UnixConn)
		check(t, pair[i].SetDeadline(time.Now().Add(3*time.Second)))
		defer pair[i].Close()
	}
	a, b := pair[0], pair[1]
	var dirs [2]*os.File
	defer func() { closePrivateFiles(dirs) }()
	for i := range dirs {
		dirs[i], err = os.Open(t.TempDir())
		check(t, err)
	}
	id := func(i int) vethNode { return vethHeld(dirs[i], os.ModeDir, 0) }
	before := [2]vethNode{id(0), id(1)}
	tag := [32]byte{7}
	if privateSendFiles(a, tag, [2]*os.File{dirs[0], dirs[0]}) || !privateSendFiles(a, tag, dirs) {
		t.Fatal("same directory accepted, or local send failed")
	}
	if copies, _, ok := privateRecvFiles(b, os.Getpid()+1); ok || copies != ([2]*os.File{}) {
		closePrivateFiles(copies)
		t.Fatal("wrong kernel peer accepted")
	}
	if !privateSendFiles(a, tag, dirs) {
		t.Fatal("second local send failed")
	}
	copies, got, ok := privateRecvFiles(b, os.Getpid())
	defer closePrivateFiles(copies)
	root := os.Getuid() == 0 && os.Getgid() == 0 && os.Getpid() > 1
	if ok != root || (ok && (got != tag || !ownsVethPin(copies[0], before[0]) || !ownsVethPin(copies[1], before[1]))) {
		t.Fatal("credential or file identity confusion")
	}
	if !privateSignal(b, tag) {
		t.Fatal("missing reverse message")
	}
	if x, ok := privateReadSignal(a, os.Getpid()); ok != root || (ok && x != tag) {
		t.Fatal("wrong signal identity")
	}
	if id(0) != before[0] || id(1) != before[1] || vethHeld(dirs[0], os.ModeDir, privateSysfs).valid() {
		t.Fatal("lost originals or accepted non-sysfs")
	}
}
