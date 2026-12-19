package lxcnic

import (
	"context"
	"io"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// Standalone v2 lab scope. The caller's namespaces and mounts are never
// entered, renamed, reconfigured or used for creating a pair. A private
// sysfs view is needed: /sys inherited over exec is still the host view.
const (
	privateSysfs = 0x62656572
	privateNSFS  = 0x6e736673
)

func closePrivateFiles(files [2]*os.File) {
	for _, f := range files {
		if f != nil {
			_ = f.Close()
		}
	}
}

func privateDirectory(parent *os.File, name string) (dir *os.File) {
	switch name {
	case ".", "devices", "virtual", "net", "fvtest0", "fvtest1":
	default:
		return nil
	}
	vethControl(parent, func(root uintptr) bool {
		fd, err := syscall.Openat(int(root), name, syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			dir = os.NewFile(uintptr(fd), "private-sysfs-directory")
		}
		return err == nil
	})
	return dir
}

// Linux amd64 and arm64 use the same fsopen/fsconfig/fsmount numbers.
// No mount target, move_mount, shell, bind, setns or /sys path fallback.
// Closing the last descriptor drops our detached mount reference.
func privateNetDirectory() *os.File {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return nil
	}
	const (
		fsopen     = 430
		fsconfig   = 431
		fsmount    = 432
		create     = 6             // FSCONFIG_CMD_CREATE
		mountFlags = 1 | 2 | 4 | 8 // MOUNT_ATTR_RDONLY | NOSUID | NODEV | NOEXEC
	)
	name := []byte("sysfs\x00")
	fs, _, err := syscall.Syscall(fsopen, uintptr(unsafe.Pointer(&name[0])), 1, 0) // FSOPEN_CLOEXEC
	runtime.KeepAlive(name)
	if err != 0 {
		return nil
	}
	defer syscall.Close(int(fs))
	if _, _, err := syscall.Syscall6(fsconfig, fs, create, 0, 0, 0, 0); err != 0 {
		return nil
	}
	root, _, err := syscall.Syscall(fsmount, fs, 1, mountFlags) // FSMOUNT_CLOEXEC
	if err != 0 {
		return nil
	}
	f := os.NewFile(root, "detached-private-sysfs")
	for _, leaf := range []string{"devices", "virtual", "net"} {
		next := privateDirectory(f, leaf)
		f.Close()
		if next == nil {
			return nil
		}
		f = next
	}
	return f
}

// Never invoke modprobe. Require the veth driver to be observable as
// already live before admission and again at dispatch. This does not
// prevent a concurrent privileged administrator unloading a module.
func privateDriverPresent() bool {
	f, err := os.OpenFile("/sys/module/veth", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	return vethHeld(f, os.ModeDir, privateSysfs).valid() && vethLeaf(f, "initstate", 32) == "live\n"
}

type privateSpace struct {
	pid                  int
	host, net, directory vethNode
	ns, dir              *os.File
}

func privateSpaceFrom(pid int, f [2]*os.File) privateSpace {
	host, err := os.Open("/proc/1/ns/net")
	if err != nil {
		return privateSpace{}
	}
	defer host.Close()
	return privateSpace{pid, vethHeld(host, 0, privateNSFS), vethHeld(f[0], 0, privateNSFS),
		vethHeld(f[1], os.ModeDir, privateSysfs), f[0], f[1]}
}

func (s privateSpace) current() bool {
	if s.pid <= 1 || !s.host.valid() || !s.net.valid() || s.net.Dev != s.host.Dev || s.net == s.host ||
		!s.directory.valid() || !ownsVethPin(s.ns, s.net) || !ownsVethPin(s.dir, s.directory) ||
		!s.host.same("/proc/1/ns/net") || !s.net.same("/proc/"+strconv.Itoa(s.pid)+"/ns/net") {
		return false
	}
	var hostFS syscall.Stat_t
	return syscall.Stat("/sys", &hostFS) == nil && uint64(hostFS.Dev) != s.directory.Dev
}

func (s privateSpace) creator(ctx context.Context) bool {
	return ctx != nil && ctx.Err() == nil && s.pid == os.Getpid() && s.current() &&
		s.net.same("/proc/thread-self/ns/net") && s.host.same("/proc/"+strconv.Itoa(os.Getppid())+"/ns/net") &&
		privateDriverPresent()
}

func privateNames(populated bool) []string {
	if populated {
		return []string{"fvtest0", "fvtest1", "lo"}
	}
	return []string{"lo"}
}

func privateNoTraffic(raw string, populated bool) bool {
	return privateTrafficFor(raw, privateNames(populated))
}

func privateTrafficFor(raw string, want []string) bool {
	lines := strings.Split(raw, "\n")
	if len(lines) != len(want)+3 || lines[len(lines)-1] != "" ||
		strings.Join(strings.Fields(lines[0]), " ") != "Inter-| Receive | Transmit" ||
		strings.Join(strings.Fields(lines[1]), " ") != "face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed" {
		return false
	}
	var names []string
	for _, line := range lines[2 : len(lines)-1] {
		name, rest, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || strings.Join(strings.Fields(rest), " ") != "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0" {
			return false
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return slices.Equal(names, want)
}

// Require the complete namespace inventory as well as the virtual-only
// view; an additional physical interface does not appear in the latter.
func (s privateSpace) inventory(populated bool) bool {
	return s.inventoryFor(privateNames(populated))
}

func (s privateSpace) inventoryFor(want []string) bool {
	if !s.current() {
		return false
	}
	list := privateDirectory(s.dir, ".")
	if list == nil {
		return false
	}
	names, err := list.Readdirnames(4)
	list.Close()
	slices.Sort(names)
	if err != nil || !slices.Equal(names, want) {
		return false
	}
	f, err := os.Open("/proc/" + strconv.Itoa(s.pid) + "/net/dev")
	if err != nil {
		return false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	return err == nil && len(raw) <= 4096 && privateTrafficFor(string(raw), want) && s.current()
}

// Compare a freshly read directory entry to the pinned handle, never
// adopt a new inode from a name. Require both handles to be on this
// private sysfs superblock and to remain bound until the final check.
func (s privateSpace) intact(n privatePairNonce, pair [2]*os.File) bool {
	if n == (privatePairNonce{}) || !s.inventory(true) {
		return false
	}
	var prev vethNode
	for i, e := range n.ends() {
		id := s.device(e, pair[i])
		if !id.valid() || id == prev {
			return false
		}
		prev = id
	}
	return s.inventory(true)
}

// device verifies a previously retained descriptor against precisely
// one entry in the already-pinned private view.
func (s privateSpace) device(e vethExpected, f *os.File) vethNode {
	id := vethHeld(f, os.ModeDir, privateSysfs)
	if id.Dev != s.directory.Dev || id == s.directory || !ownsVethPin(f, id) ||
		!e.inSysfs(f) || vethLeaf(f, "flags", 64) != "0x1002\n" {
		return vethNode{}
	}
	entry := privateDirectory(s.dir, e.name)
	if entry == nil {
		return vethNode{}
	}
	defer entry.Close()
	if !ownsVethPin(entry, id) {
		return vethNode{}
	}
	return id
}
