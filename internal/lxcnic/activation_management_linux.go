package lxcnic

import (
	"context"
	"io"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"fnos-router/internal/lxcreview"
)

// Optional evidence of a Linux local-virtual-console endpoint. It does not
// attest to human presence, an independent management route, a physical
// framebuffer or hypervisor backend, or a safe network containment state.
// Keep this descriptor in the independent supervisor, not the controller.
type localManagementConsole struct {
	file *os.File
	cut  managementCut
}

type managementCut struct {
	process, terminal        switchFile
	born                     uint64
	pid, session, foreground int
	device                   uint32
	active                   uint16
}

// Exact snapshots are not a continuity proof between calls. A later
// process with the same numeric IDs or a replaced device cannot reuse one.
func (c managementCut) same(other managementCut) bool {
	return c == other && c.born != 0 && c.process.Inode != 0 && c.terminal.Inode != 0 && c.pid > 1 &&
		(terminalObservation{c.device, c.session, c.foreground, c.active}).localVT()
}

const managementTerminal = "/dev/tty"

func openManagementTerminal() (*os.File, error) {
	return os.OpenFile(managementTerminal, os.O_RDONLY|syscall.O_NOCTTY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
}

// Never accept a path, descriptor, UID, tty name or environment supplied by
// an application. No terminal read/write (including escape sequences), VT
// switching, control acquisition, fd delegation or networking is performed.
// The application does not call this check. A missing VT is not a reason to
// tighten or relax authorization of the existing disk-only paths.
func pinLocalManagement(ctx context.Context) (*localManagementConsole, error) {
	if ctx == nil || ctx.Err() != nil || !rootOperatorScope().local(0) {
		return nil, ErrReview
	}
	f, err := openManagementTerminal()
	if err != nil {
		return nil, ErrReview
	}
	c := &localManagementConsole{file: f}
	cut, err := c.observe(ctx)
	if err != nil {
		f.Close()
		return nil, err
	}
	c.cut = cut
	return c, nil
}

func (c *localManagementConsole) close() {
	if c != nil && c.file != nil {
		c.file.Close()
	}
}

func (c *localManagementConsole) current(ctx context.Context) bool {
	cut, err := c.observe(ctx)
	return err == nil && c.cut.same(cut)
}

func sameManagementNamespace(name string) bool {
	a, err := os.Stat("/proc/thread-self/ns/" + name)
	b, other := os.Stat("/proc/1/ns/" + name)
	return err == nil && other == nil && os.SameFile(a, b)
}

func consoleProcLeaf(name string, limit int64) (string, bool) {
	f, err := os.OpenFile("/proc/self/"+name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	return string(raw), err == nil && int64(len(raw)) <= limit
}

type managementProcess struct {
	inode               switchFile
	pid, group, session int
	born                uint64
}

func currentManagementProcess() (managementProcess, bool) {
	var none managementProcess
	st, err := os.Stat("/proc/self")
	status, ok := consoleProcLeaf("status", 65536)
	if err != nil || !ok || !lxcreview.RootAccount(status) ||
		!sameManagementNamespace("pid") || !sameManagementNamespace("user") || !sameManagementNamespace("mnt") {
		return none, false
	}
	pid := os.Getpid()
	sid, _, errno := syscall.Syscall(syscall.SYS_GETSID, 0, 0, 0)
	group := syscall.Getpgrp()
	stat, ok := consoleProcLeaf("stat", 4096)
	after, e := os.Stat("/proc/self")
	b := switchStart(int32(pid), stat)
	if errno != 0 || pid <= 1 || group <= 1 || sid <= 1 || st.Sys().(*syscall.Stat_t).Uid != 0 ||
		!ok || b == 0 || e != nil || switchIdentity(st) != switchIdentity(after) {
		return none, false
	}
	return managementProcess{switchIdentity(st), pid, group, int(sid), b}, true
}

func (c *localManagementConsole) observe(ctx context.Context) (managementCut, error) {
	var none managementCut
	if c == nil || c.file == nil || ctx == nil || ctx.Err() != nil {
		return none, ErrReview
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Open and inode ownership alone do not identify the backing TTY.
	// Check the protected controlling-terminal alias, then ask the kernel
	// for the actual device, controlling session and foreground group.
	parent, err := os.Lstat("/dev")
	before, e := os.Lstat(managementTerminal)
	f, third := c.file.Stat()
	if err != nil || e != nil || third != nil || !parent.IsDir() || parent.Mode().Perm()&0022 != 0 ||
		parent.Sys().(*syscall.Stat_t).Uid != 0 || f.Mode().Type() != os.ModeDevice|os.ModeCharDevice ||
		f.Sys().(*syscall.Stat_t).Rdev != 0x500 || f.Sys().(*syscall.Stat_t).Uid != 0 ||
		switchIdentity(f) != switchIdentity(before) {
		return none, ErrReview
	}
	p, ok := currentManagementProcess()
	tty, good := observeTerminal(c.file)
	after, e := os.Lstat(managementTerminal)
	open, third := c.file.Stat()
	actual, live := currentManagementProcess()
	if !ok || !good || !live || actual != p || e != nil || third != nil ||
		switchIdentity(open) != switchIdentity(f) || switchIdentity(after) != switchIdentity(f) ||
		tty.session != p.session || tty.foreground != p.group || ctx.Err() != nil {
		return none, ErrReview
	}
	return managementCut{p.inode, switchIdentity(f), p.born, p.pid, tty.session, tty.foreground, tty.device, tty.active}, nil
}

type terminalObservation struct {
	device              uint32
	session, foreground int
	active              uint16
}

func (t terminalObservation) localVT() bool {
	// Linux new_encode_dev() assigns tty1..tty63 major 4/minor 1..63.
	// Values such as 5:0 (/dev/tty alias), 4:64 (ttyS0), /dev/console,
	// devpts slaves and alternate tty majors are not VT evidence.
	return t.device >= 0x401 && t.device <= 0x43f && uint32(t.active) == t.device-0x400 &&
		t.session > 1 && t.foreground > 1
}

func terminalGetter[T any](fd, request uintptr, value *T) bool {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(unsafe.Pointer(value)))
	return errno == 0
}

func observeTerminal(f *os.File) (terminalObservation, bool) {
	raw, err := f.SyscallConn()
	if err != nil {
		return terminalObservation{}, false
	}
	var first, last terminalObservation
	if raw.Control(func(fd uintptr) {
		sample := func() terminalObservation {
			var t terminalObservation
			var sid, pgid int32
			var vt struct{ Active, Signal, State uint16 }
			const vtGetState = 0x5603 // include/uapi/linux/vt.h
			if !terminalGetter(fd, syscall.TIOCGDEV, &t.device) || t.device < 0x401 || t.device > 0x43f ||
				!terminalGetter(fd, syscall.TIOCGSID, &sid) || !terminalGetter(fd, syscall.TIOCGPGRP, &pgid) ||
				!terminalGetter(fd, vtGetState, &vt) {
				return terminalObservation{}
			}
			t.session, t.foreground, t.active = int(sid), int(pgid), vt.Active
			return t
		}
		first, last = sample(), sample()
	}) != nil || !first.localVT() || first != last {
		return terminalObservation{}, false
	}
	return first, true
}
