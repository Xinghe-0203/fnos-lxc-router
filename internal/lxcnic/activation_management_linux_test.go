package lxcnic

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestManagementConsoleVTBounds(t *testing.T) {
	want := terminalObservation{0x401, 41, 58, 1}
	for _, v := range []terminalObservation{
		want, {0x43f, 41, 58, 63}, {0x410, 41, 58, 16},
	} {
		if !v.localVT() {
			t.Fatal("invalid encoding of a real VT")
		}
	}
	for _, change := range []func(*terminalObservation){
		func(x *terminalObservation) { x.device = 0x400 },    // /dev/tty0, not pinned
		func(x *terminalObservation) { x.device = 0x500 },    // controlling-terminal alias
		func(x *terminalObservation) { x.device = 0x501 },    // /dev/console alias
		func(x *terminalObservation) { x.device = 0x440 },    // serial, unsupported
		func(x *terminalObservation) { x.device = 0x8801 },   // devpts slave
		func(x *terminalObservation) { x.device |= 1 << 24 }, // a different major/minor
		func(x *terminalObservation) { x.session = 1 },
		func(x *terminalObservation) { x.foreground = 0 },
		func(x *terminalObservation) { x.active = 2 },
		func(x *terminalObservation) { x.active = 0 },
	} {
		invalid := want
		change(&invalid)
		if invalid.localVT() {
			t.Fatal("accepted stale or non-local terminal data")
		}
	}
}

func TestManagementConsoleForeignDescriptor(t *testing.T) {
	for _, kind := range []string{"closed", "regular", "pipe", "nil", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			var c *localManagementConsole
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch kind {
			case "regular", "closed":
				f, err := os.Create(filepath.Join(t.TempDir(), "tty"))
				check(t, err)
				defer f.Close()
				c = &localManagementConsole{file: f}
				if kind == "closed" {
					check(t, f.Close())
				}
			case "pipe":
				r, w, err := os.Pipe()
				check(t, err)
				defer r.Close()
				defer w.Close()
				c = &localManagementConsole{file: r}
			case "cancelled":
				c = &localManagementConsole{}
				cancel()
			}
			if c.current(ctx) {
				t.Fatal("invalid handle admitted")
			}
		})
	}
}

const managementTestChild = "FNOS_TEST_MANAGEMENT_CHILD"

// Exercise the production getter on real kernel-created private terminals.
// PID/session/frontend metadata alone must not admit something like SSH.
func TestManagementConsoleChild(t *testing.T) {
	mode := os.Getenv(managementTestChild)
	if mode == "" {
		return
	}
	if mode == "detached" {
		f, err := openManagementTerminal()
		if err == nil {
			f.Close()
			t.Fatal("an unrelated descriptor became the controlling tty")
		}
		if c, e := pinLocalManagement(t.Context()); c != nil || e != ErrReview {
			t.Fatal("admitted a detached process")
		}
		return
	}
	if mode != "pty" {
		t.Fatal("unknown child")
	}
	f, err := openManagementTerminal()
	check(t, err)
	defer f.Close()
	raw, err := f.SyscallConn()
	check(t, err)
	var dev uint32
	var sid, pgid int32
	var cloexec bool
	onTTY := false
	check(t, raw.Control(func(fd uintptr) {
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
		cloexec = errno == 0 && flags&syscall.FD_CLOEXEC != 0
		onTTY = terminalGetter(fd, syscall.TIOCGDEV, &dev) && terminalGetter(fd, syscall.TIOCGSID, &sid) &&
			terminalGetter(fd, syscall.TIOCGPGRP, &pgid)
	}))
	if !onTTY || !cloexec || dev == 0 || int(sid) != os.Getpid() || int(pgid) != syscall.Getpgrp() {
		t.Fatal("fixture did not own foreground controlling terminal")
	}
	if _, ok := observeTerminal(f); ok {
		t.Fatal("accepted a PTY as a local VT")
	}
	if c, err := pinLocalManagement(t.Context()); c != nil || err != ErrReview {
		t.Fatal("accepted a serial/SSH-like authority")
	}
}

func TestManagementConsoleProcessBoundary(t *testing.T) {
	for _, mode := range []string{"detached", "pty"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			exe, err := os.Executable()
			check(t, err)
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestManagementConsoleChild$")
			cmd.Env = []string{managementTestChild + "=" + mode, "GORACE=atexit_sleep_ms=0 halt_on_error=1"}
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if mode == "pty" {
				master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
				check(t, err)
				defer master.Close()
				var lck int32
				if !terminalGetter(master.Fd(), syscall.TIOCSPTLCK, &lck) {
					t.Fatal("cannot unlock disposable PTY")
				}
				const tiocgptpeer = 0x5441
				fd, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), tiocgptpeer, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC)
				if errno != 0 {
					t.Fatal("cannot open disposable PTY peer", errno)
				}
				slave := os.NewFile(fd, "disposable-pty")
				defer slave.Close()
				cmd.SysProcAttr.Setctty = true
				cmd.Stdin = slave
			}
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("unexpected child outcome: %v\n%s", err, b)
			}
		})
	}
}

func TestManagementConsoleGeneration(t *testing.T) {
	first := managementCut{
		process: switchFile{Device: 17, Inode: 401}, terminal: switchFile{Device: 29, Inode: 413},
		born: 26, pid: 55, session: 18, foreground: 55, device: 0x403, active: 3,
	}
	if !first.same(first) || (managementCut{}).same(managementCut{}) {
		t.Fatal("invalid pin identity")
	}
	for _, edit := range []func(*managementCut){
		func(p *managementCut) { p.born++ }, // a reused PID
		func(p *managementCut) { p.process.Inode++ },
		func(p *managementCut) { p.process.Changed.Nsec++ },
		func(p *managementCut) { p.terminal.Inode++ }, // same major/minor, replaced node
		func(p *managementCut) { p.terminal.Changed.Nsec++ },
		func(p *managementCut) { p.pid++ },
		func(p *managementCut) { p.session++ },
		func(p *managementCut) { p.foreground++ },
		func(p *managementCut) { p.device++; p.active++ },
	} {
		after := first
		edit(&after)
		if first.same(after) {
			t.Fatal("accepted a changed generation or foreground endpoint")
		}
	}
}
