//go:build custodyfixture

package lxcnic

import (
	"context"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// Local IPC only. Two ordinary temporary directories and an anonymous
// socketpair exercise the actual one-shot sendmsg path. The unprivileged
// actor is not admitted by ServeNativeCapture, and these are not sysfs.
func TestNativeCaptureKernelPair(t *testing.T) {
	l, session, h, frame, offer := captureFixture(t)
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	check(t, err)
	check(t, syscall.SetsockoptInt(pair[1], syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1))
	var ends [2]*net.UnixConn
	for i, fd := range pair {
		f := os.NewFile(uintptr(fd), "anonymous-capture-test")
		c, e := net.FileConn(f)
		check(t, f.Close())
		check(t, e)
		ends[i] = c.(*net.UnixConn)
		defer ends[i].Close()
	}
	sender, receiver := ends[0], ends[1]
	check(t, receiver.SetReadDeadline(time.Now().Add(2*time.Second)))
	ctx := t.Context()
	a := offer.Event.Arm
	if offer.intact() {
		t.Fatal("temporary fixture treated as sysfs")
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if offer.writePair(stopped, sender, a) {
		t.Fatal("sent after cancellation")
	}
	for _, change := range []func(*NativeCaptureOffer){
		func(o *NativeCaptureOffer) { o.Originals[0] = nil },
		func(o *NativeCaptureOffer) { o.Originals[1] = o.Originals[0] },
		func(o *NativeCaptureOffer) { o.Originals[0], o.Originals[1] = o.Originals[1], o.Originals[0] },
		func(o *NativeCaptureOffer) { o.Signature[0]++ },
		func(o *NativeCaptureOffer) { o.Event.Sequence += 2 },
	} {
		bad := offer
		change(&bad)
		if bad.writePair(ctx, sender, a) {
			t.Fatal("unexpected datagram")
		}
	}
	if !offer.writePair(ctx, sender, a) {
		t.Fatal("pair not delivered")
	}
	var body [birthProofSize]byte
	oob := make([]byte, birthControlSize())
	n, m, flags, _, err := receiver.ReadMsgUnix(body[:], oob)
	check(t, err)
	if n != len(body) || m != len(oob) || flags&^syscall.MSG_CMSG_CLOEXEC != 0 {
		t.Fatal("bad kernel packet size or flags")
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:m])
	check(t, err)
	if len(msgs) != 2 {
		t.Fatal("missing kernel controls")
	}
	rights, err := syscall.ParseUnixRights(&msgs[1])
	check(t, err)
	copied := make([]*os.File, 0, len(rights))
	for _, fd := range rights {
		f := os.NewFile(uintptr(fd), "test-duplicate")
		defer f.Close()
		copied = append(copied, f)
	}
	cred, err := syscall.ParseUnixCredentials(&msgs[0])
	check(t, err)
	self := syscall.Ucred{Pid: int32(os.Getpid()), Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())}
	if len(copied) != 2 || cred == nil || *cred != self || h.Owner.Cred == self {
		t.Fatal("sender missing or misclassified")
	}
	got, ok := session.verifyOffer(frame[:], body[:], [2]*os.File(copied))
	if !ok || got.Hold != a.Marker || got.Generation != l.offer.Generation {
		t.Fatal("lost packet identity")
	}
	for i, f := range copied {
		if f.Fd() == offer.Originals[i].Fd() {
			t.Fatal("original descriptor escaped")
		}
		check(t, f.Close())
		if !ownsVethPin(offer.Originals[i], offer.Event.Devices[i]) {
			t.Fatal("lost original")
		}
	}
	raw, err := receiver.SyscallConn()
	check(t, err)
	check(t, raw.Control(func(fd uintptr) {
		if !vethQueueEmpty(int(fd)) {
			t.Error("extra datagram or retry")
		}
		// Avoid Linux's SO_PASSCRED auto-bind when simulating an
		// unexpected owner packet in the reverse direction.
		if e := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_PASSCRED, 0); e != nil {
			t.Error(e)
		}
	}))
	if _, err := receiver.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if offer.writePair(ctx, sender, a) {
		t.Fatal("unexpected inbound packet ignored")
	}
	check(t, receiver.Close())
	if offer.writePair(ctx, sender, a) {
		t.Fatal("closed channel accepted")
	}
	for i, f := range offer.Originals {
		if !ownsVethPin(f, offer.Event.Devices[i]) {
			t.Fatal("original lost after disconnection")
		}
	}
}
