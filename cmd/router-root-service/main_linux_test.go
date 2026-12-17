package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/lxcroot"
)

func TestEntryPoint(t *testing.T) {
	args := []string{"serve", "10001", "10002", "215", strings.Repeat("ab", 32)}
	calls := 0
	launch := func(_ context.Context, e enrollment) bool {
		calls++
		return e.peer == (syscall.Ucred{Pid: 215, Uid: 10001, Gid: 10002}) && e.digest[0] == 171
	}
	if run(context.Background(), args, io.Discard, launch) != 0 || calls != 1 {
		t.Fatal("unexpected launch")
	}
	for i, list := range [][]string{
		{"status", "serve ", "run", "start", "exec", "/bin/sh"},
		{"0", "-1", "001", "4294967295", "10001\x00"},
		{"0", "+1", "1 ", "2;stop"},
		{"0", "1", "-1", "001", "2147483648", "4294967295"},
		{strings.Repeat("00", 32), strings.Repeat("AB", 32), args[4] + "0", strings.Repeat("a", 63), strings.Repeat("z", 64)},
	} {
		for _, val := range list {
			bad := append([]string(nil), args...)
			bad[i] = val
			var buf bytes.Buffer
			if run(context.Background(), bad, &buf, launch) != 2 || buf.String() != usage+"\n" {
				t.Fatal("bad args accepted")
			}
		}
	}
	for _, bad := range [][]string{nil, args[:4], append(args, "--socket=/tmp/example")} {
		if run(context.Background(), bad, io.Discard, launch) != 2 {
			t.Fatal("wrong number of args")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if run(ctx, args, io.Discard, launch) != 1 || calls != 1 {
		t.Fatal("cancel bypass")
	}
	if os.Getuid() != 0 && run(context.Background(), args, io.Discard, start) != 1 {
		t.Fatal("unprivileged launch accepted")
	}
}

func TestImageAndBirth(t *testing.T) {
	line := "215 (weird) name ) S " + strings.Repeat("0 ", 18) + "42 0"
	if born(line, 215) != 42 || born(line, 216) != 0 || born(strings.Replace(line, ") S", ") Z", 1), 215) != 0 || born("215 (x)", 215) != 0 {
		t.Fatal("wrong process identity")
	}
	e := enrollment{peer: syscall.Ucred{Uid: 10001}}
	st := syscall.Stat_t{Uid: 10001, Mode: syscall.S_IFREG | 0755, Size: 1024, Nlink: 1, Ino: 10}
	if !e.permits(st) || program(st) {
		t.Fatal("package image used as root program")
	}
	st.Uid = 0
	if !e.permits(st) || !program(st) {
		t.Fatal("denied protected file")
	}
	for _, change := range []func(*syscall.Stat_t){
		func(s *syscall.Stat_t) { s.Uid = 10002 },
		func(s *syscall.Stat_t) { s.Mode |= 0002 },
		func(s *syscall.Stat_t) { s.Mode |= 07000 },
		func(s *syscall.Stat_t) { s.Mode = syscall.S_IFLNK | 0755 },
		func(s *syscall.Stat_t) { s.Size = 0 },
		func(s *syscall.Stat_t) { s.Mode = syscall.S_IFREG | 0600 },
	} {
		bad := st
		change(&bad)
		if e.permits(bad) || program(bad) {
			t.Fatalf("accepted %+v", bad)
		}
	}
	// fnOS application volumes expose an ACL mask as group-write. The
	// pinned manager file may carry it; root ELF metadata and world-writable
	// files may not.
	masked := st
	masked.Mode |= 0020
	if !e.permits(masked) || program(masked) {
		t.Fatal("fnOS ACL manager mode rejected or accepted as a root program")
	}
	st.Ctim.Sec++
	a := stamp(st)
	st.Ctim.Sec++
	if a == stamp(st) {
		t.Fatal("ctime not pinned")
	}
	st.Nlink = 2
	if e.permits(st) {
		t.Fatal("manager hardlink")
	}
	st.Nlink = 1
	st.Size = 129 << 20
	if e.permits(st) {
		t.Fatal("unbounded digest")
	}
}

func TestMetadata(t *testing.T) {
	s := metadata(func(name string) bool { return name != "/usr/bin/ovs-vsctl" }, func() bool { return true })
	if s != (lxcroot.Status{LXCInstalled: true, OVSInstalled: true, StorageReady: true}) {
		t.Fatal(s)
	}
	for _, missing := range []string{"lxc-create", "lxc-info", "lxc-start", "lxc-stop"} {
		s = metadata(func(name string) bool { return name != "/usr/bin/"+missing && !strings.Contains(name, "ovs-") }, func() bool { return false })
		if s != (lxcroot.Status{}) {
			t.Fatalf("partial setup: %+v", s)
		}
	}
	for _, missing := range []string{"", "prepared", "records", "instances", "reviews", ".lock", "cross-device", "replacement"} {
		calls := 0
		ok := storageLayout(func(name string) (syscall.Stat_t, bool) {
			calls++
			st := syscall.Stat_t{Dev: 1, Ino: 10}
			if missing == "cross-device" && name == store+"/reviews" {
				st.Dev++
			}
			if missing == "replacement" && calls > 1 && name == store {
				st.Ino++
			}
			return st, name != store+"/"+missing
		})
		if ok != (missing == "") {
			t.Fatalf("bad layout result: %s %t", missing, ok)
		}
	}
}

type fakeEndpoint struct {
	stale, failClose, failNext bool
	nextStep                   func()
	drained                    int
}

func (b *fakeEndpoint) current() bool { return !b.stale }
func (b *fakeEndpoint) drain() bool   { b.drained++; return !b.failClose }
func (b *fakeEndpoint) next(ctx context.Context, valid func() bool, r request) bool {
	if !valid() {
		return false
	}
	b.nextStep()
	return !b.failNext
}

func TestShutdownReceipts(t *testing.T) {
	for _, test := range []struct {
		mode, output string
		success      bool
	}{
		{"term", "ready\nstopped\n", true}, {"manager-gone", "ready\nstopped\n", true},
		{"invalid-enrollment", "", false}, {"already-stale", "", false},
		{"accept-failed", "ready\n", false}, {"unlink-failed", "ready\n", false},
		{"changed-socket", "ready\n", false},
	} {
		t.Run(test.mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			current := test.mode != "invalid-enrollment"
			b := &fakeEndpoint{failClose: test.mode == "unlink-failed", failNext: test.mode == "accept-failed", stale: test.mode == "already-stale"}
			b.nextStep = func() {
				switch test.mode {
				case "manager-gone":
					current = false
				case "changed-socket":
					b.stale = true
				default:
					cancel()
				}
			}
			var out bytes.Buffer
			if got := supervise(ctx, &out, b, func() bool { return current }, request{}); got != test.success || out.String() != test.output || b.drained != 1 {
				t.Fatalf("supervise: %t, %q, drained %d", got, out.String(), b.drained)
			}
		})
	}
}

func TestManualManagerHasNoInheritedPrivilege(t *testing.T) {
	const good = "Uid:\t501 501 501 501\nGid:\t502 502 502 502\nGroups:\t\n" +
		"CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n" +
		"CapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\n"
	if !manualAccount(good, 501, 502) {
		t.Fatal("dropped manager rejected")
	}
	for _, field := range strings.Split(strings.TrimSuffix(good, "\n"), "\n") {
		for _, changed := range []string{"", field + "1\n", field + "\n" + field + "\n"} {
			if manualAccount(strings.Replace(good, field+"\n", changed, 1), 501, 502) {
				t.Fatalf("accepted altered field %q", field)
			}
		}
	}
	if manualAccount(good, 500, 502) || manualAccount(good, 501, 501) {
		t.Fatal("wrong account")
	}
}
