package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"fnos-router/internal/lxcreview"
	"fnos-router/internal/lxcroot"
)

type fakeChannel struct {
	raw   string
	anc   []byte
	flags int
	err   error
	out   []string
}

func (f *fakeChannel) ReadMsgUnix(b, o []byte) (int, int, int, *net.UnixAddr, error) {
	return copy(b, f.raw), copy(o, f.anc), f.flags, nil, f.err
}

func (f *fakeChannel) Write(b []byte) (int, error) {
	f.out = append(f.out, string(b))
	return len(b), nil
}

func TestRejectUnknownFramesBeforeInspection(t *testing.T) {
	peer := syscall.Ucred{Uid: 501, Gid: 502, Pid: 702}
	msg := syscall.UnixCredentials(&peer)
	calls := 0
	r := request{peer: peer, inspect: func() lxcroot.Status { calls++; return lxcroot.Status{OVSInstalled: true} }}
	valid := func() bool { return true }
	for _, bad := range []string{"", "status", "status/v2", "status/v1\n", "status/v1\x00", "start", "stop", "ovs", "../", "status/v1:/tmp/target", strings.Repeat("x", 500)} {
		c := &fakeChannel{raw: bad, anc: msg}
		r.reply(context.Background(), c, valid)
		if calls != 0 || len(c.out) != 1 {
			t.Fatalf("accepted %q", bad)
		}
	}
	for _, bad := range []fakeChannel{
		{}, {anc: msg, flags: syscall.MSG_CTRUNC}, {anc: msg, flags: syscall.MSG_TRUNC},
		{anc: msg, err: errors.New("no frame")}, {anc: syscall.UnixCredentials(&syscall.Ucred{Pid: 701, Uid: 501, Gid: 502})},
		{anc: syscall.UnixCredentials(&syscall.Ucred{Pid: 702, Uid: 504, Gid: 502})},
		{anc: syscall.UnixCredentials(&syscall.Ucred{Pid: 702, Uid: 501, Gid: 503})},
	} {
		bad.raw = lxcroot.Request
		r.reply(context.Background(), &bad, valid)
		if calls != 0 || len(bad.out) != 1 {
			t.Fatal("accepted invalid proof")
		}
	}
	if sender(append(msg, msg...), 0, peer) {
		t.Fatal("duplicate credentials accepted")
	}
	c := &fakeChannel{raw: lxcroot.Request, anc: msg}
	r.reply(context.Background(), c, valid)
	if calls != 1 || strings.Join(c.out, "/") != "ready/v1/status/v1:010" {
		t.Fatal(c.out, calls)
	}
	for _, when := range []int{1, 2} {
		step := 0
		c := &fakeChannel{raw: lxcroot.Request, anc: msg}
		r.reply(context.Background(), c, func() bool { step++; return step != when })
		if len(c.out) != 1 {
			t.Fatal("released report after identity change")
		}
	}
}

func TestUnexpectedRightsAreClosed(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	fd, err := syscall.Dup(int(w.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if sender(syscall.UnixRights(fd), syscall.MSG_CTRUNC, syscall.Ucred{}) {
		t.Fatal("accepted descriptor")
	}
	if syscall.Fstat(fd, &syscall.Stat_t{}) != syscall.EBADF {
		_ = syscall.Close(fd)
		t.Fatal("descriptor leak")
	}
}

// Anonymous connected sockets exercise kernel identity and packet boundaries
// without listening on any host, app or filesystem endpoint.
func TestAnonymousKernelRoundTrip(t *testing.T) {
	raw, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skip("no Unix socket pair in this sandbox")
	}
	if err != nil {
		t.Fatal(err)
	}
	files := []*os.File{os.NewFile(uintptr(raw[0]), "a"), os.NewFile(uintptr(raw[1]), "b")}
	defer files[0].Close()
	defer files[1].Close()
	conn := func(i int) *net.UnixConn {
		v, err := net.FileConn(files[i])
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = v.Close() })
		if err := v.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return v.(*net.UnixConn)
	}
	a, b := conn(0), conn(1)
	u, err := lxcreview.Peer(a)
	if err != nil || u.Pid != int32(os.Getpid()) || u.Uid != uint32(os.Getuid()) || u.Gid != uint32(os.Getgid()) || !enableCredentials(a) {
		t.Fatal("SO_PEERCRED / SO_PASSCRED")
	}
	if _, err = b.Write([]byte(lxcroot.Request)); err != nil {
		t.Fatal(err)
	}
	status := lxcroot.Status{StorageReady: true}
	request{u, func() lxcroot.Status { return status }}.reply(context.Background(), a, func() bool { return true })
	for _, want := range [][]byte{[]byte(lxcroot.Hello), status.Packet()} {
		got, err := lxcreview.Packet(b, lxcreview.MaxReceipt)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("frame: %q, err: %v", got, err)
		}
	}
}

func TestRemoveOnlyOriginalEmptyRuntimeDirectory(t *testing.T) {
	for _, mode := range []string{"empty", "nonempty", "replacement", "missing", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			name := t.TempDir() + "/runtime"
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.Mkdir(name, 0700))
			d, err := os.Open(name)
			must(err)
			defer d.Close()
			switch mode {
			case "nonempty":
				must(os.WriteFile(name+"/keep", []byte("untouched"), 0600))
			case "replacement":
				must(os.Rename(name, name+".old"))
				must(os.Mkdir(name, 0700))
			case "missing":
				must(os.Rename(name, name+".old"))
			case "symlink":
				must(os.Rename(name, name+".old"))
				must(os.Symlink(name+".old", name))
			}
			if removeOwnedEmpty(d) != (mode == "empty") {
				t.Fatal("unsafe cleanup result")
			}
			_, err = os.Lstat(name)
			if (mode == "empty" || mode == "missing") != errors.Is(err, os.ErrNotExist) {
				t.Fatal("wrong retained entry")
			}
			if mode == "nonempty" {
				v, err := os.ReadFile(name + "/keep")
				must(err)
				if string(v) != "untouched" {
					t.Fatal("contents changed")
				}
			}
		})
	}
}
