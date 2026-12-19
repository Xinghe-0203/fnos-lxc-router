//go:build custodyfixture

package lxcnic

import (
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// Local negative-only kernel fixture. No bind, listen, connect, name or IP.
// Only the receiving end enables SO_PASSCRED: an unbound sequenced-packet
// sender with that option could otherwise acquire an abstract name.
func TestCustodyAnonymousKernelCredentialIsNotAuthority(t *testing.T) {
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	check(t, err)
	defer syscall.Close(pair[0])
	r := os.NewFile(uintptr(pair[1]), "test-receiver")
	defer r.Close()
	check(t, syscall.SetsockoptInt(pair[1], syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1))
	raw, err := net.FileConn(r)
	check(t, err)
	defer raw.Close()
	receiver := raw.(*net.UnixConn)
	check(t, receiver.SetReadDeadline(time.Now().Add(time.Second)))
	want := syscall.Ucred{Pid: int32(os.Getpid()), Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())}
	for _, size := range []int{64, 65} {
		check(t, syscall.Sendto(pair[0], make([]byte, size), syscall.MSG_DONTWAIT, nil))
		if vethQueueEmpty(pair[1]) {
			t.Fatal("queued packet not detected")
		}
		oob := make([]byte, syscall.CmsgSpace(syscall.SizeofUcred))
		n, k, flags, _, e := receiver.ReadMsgUnix(make([]byte, 64), oob)
		check(t, e)
		if n != 64 || custodySender(oob[:k], flags, want) != (size == 64) || !vethQueueEmpty(pair[1]) {
			t.Fatalf("size=%d n=%d oob=%d flags=%x", size, n, k, flags)
		}
	}
	for _, fd := range pair {
		addr, e := syscall.Getsockname(fd)
		check(t, e)
		// Go represents a zero sun_path as "@"; Linux auto-bind appends five hex digits.
		if name := addr.(*syscall.SockaddrUnix).Name; name != "" && name != "@" {
			t.Fatal("unexpected socket name")
		}
	}
	if link, e := NewCustodyLink(receiver, CustodyPeer{Cred: want}); e != ErrPending || link != nil {
		t.Fatal("anonymous self-identity was trusted")
	}
}
