package openclashmeta

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"fnos-router/internal/lxcreview"
)

// This path is for an already-authorized host operator. It neither requests
// privilege nor accepts a desktop/web session as evidence. All three standard
// descriptors and /dev/tty must remain on the same active Linux foreground VT.
type operatorTTY24 struct {
	fd, group, session int
	device             uint32
}

func hostAdmin24() bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var fs syscall.Statfs_t
	if runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 ||
		syscall.Statfs("/proc/self", &fs) != nil || fs.Type != 0x9fa0 {
		return false
	}
	status, err := os.ReadFile("/proc/thread-self/status")
	if err != nil || len(status) > 65536 || !lxcreview.RootAccount(string(status)) {
		return false
	}
	for _, name := range []string{"uid_map", "gid_map"} {
		raw, e := os.ReadFile("/proc/thread-self/" + name)
		if e != nil || len(raw) > 4096 || strings.Join(strings.Fields(string(raw)), " ") != "0 0 4294967295" {
			return false
		}
	}
	for _, name := range []string{"pid", "user", "mnt", "net"} {
		self, e := os.Stat("/proc/thread-self/ns/" + name)
		init, other := os.Stat("/proc/1/ns/" + name)
		if e != nil || other != nil || !os.SameFile(self, init) {
			return false
		}
	}
	path, err := os.Executable()
	target, e := os.Stat("/proc/self/exe")
	if err != nil || e != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	for item := path; ; item = filepath.Dir(item) {
		st, e := os.Lstat(item)
		if e != nil || st.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return false
		}
		if item == path {
			if !os.SameFile(target, st) || !st.Mode().IsRegular() || st.Mode()&0100 == 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
				return false
			}
		} else if !st.IsDir() {
			return false
		}
		if item == "/" {
			return true
		}
	}
}

func ioctl24[T any](fd int, cmd uintptr, value *T) bool {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), cmd, uintptr(unsafe.Pointer(value)))
	return e == 0
}

func openTTY24() (*operatorTTY24, error) {
	if !hostAdmin24() {
		return nil, ErrDeclined
	}
	fd, e := syscall.Open("/dev/tty", syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_RDWR|syscall.O_NOCTTY, 0)
	if e != nil {
		return nil, ErrDeclined
	}
	sid, _, errno := syscall.Syscall(syscall.SYS_GETSID, 0, 0, 0)
	t := &operatorTTY24{fd: fd, group: syscall.Getpgrp(), session: int(sid)}
	if fd <= 2 || errno != 0 || t.session <= 1 || t.group <= 1 || !ioctl24(fd, syscall.TIOCGDEV, &t.device) ||
		t.device < 0x401 || t.device > 0x43f || !t.live(true) {
		syscall.Close(fd)
		return nil, ErrDeclined
	}
	return t, nil
}

func (t *operatorTTY24) live(empty bool) bool {
	var f, alias syscall.Stat_t
	if syscall.Fstat(t.fd, &f) != nil || f.Mode&syscall.S_IFMT != syscall.S_IFCHR || f.Uid != 0 || f.Rdev != 0x500 ||
		syscall.Lstat("/dev/tty", &alias) != nil || alias.Dev != f.Dev || alias.Ino != f.Ino || !hostAdmin24() {
		return false
	}
	for _, fd := range []int{0, 1, 2, t.fd} {
		var dev uint32
		if !ioctl24(fd, syscall.TIOCGDEV, &dev) || dev != t.device {
			return false
		}
	}
	var vt struct{ Active, Signal, State uint16 }
	var session, group, pending int32
	var term syscall.Termios
	return ioctl24(t.fd, 0x5603, &vt) && uint32(vt.Active) == t.device-0x400 &&
		ioctl24(t.fd, syscall.TIOCGSID, &session) && int(session) == t.session &&
		ioctl24(t.fd, syscall.TIOCGPGRP, &group) && int(group) == t.group && t.group == syscall.Getpgrp() &&
		ioctl24(t.fd, syscall.TCGETS, &term) && term.Lflag&syscall.ICANON != 0 && term.Lflag&syscall.ISIG != 0 &&
		(!empty || ioctl24(t.fd, syscall.TIOCINQ, &pending) && pending == 0)
}

func (t *operatorTTY24) exchange(ctx context.Context, summary string) (string, error) {
	if len(summary) == 0 || len(summary) > 8192 || ctx.Err() != nil || !t.live(true) {
		return "", ErrDeclined
	}
	raw := []byte(summary)
	var line [129]byte
	for ctx.Err() == nil && t.live(false) {
		var n int
		var e error
		if len(raw) > 0 {
			n, e = syscall.Write(t.fd, raw)
			if e == nil && n > 0 {
				raw = raw[n:]
				continue
			}
		} else {
			n, e = syscall.Read(t.fd, line[:])
			if e == nil && n > 0 && n < len(line) && line[n-1] == '\n' && t.live(true) && ctx.Err() == nil {
				return string(line[:n]), nil
			}
		}
		if e != syscall.EINTR && e != syscall.EAGAIN {
			return "", ErrDeclined
		}
		select {
		case <-ctx.Done():
			return "", ErrDeclined
		case <-time.After(50 * time.Millisecond):
		}
	}
	return "", ErrDeclined
}

func challenge24(ctx context.Context, review Review, permit permit24, exchange func(context.Context, string) (string, error)) bool {
	var nonce [12]byte
	rand.Read(nonce[:])
	if nonce == [12]byte{} || ctx.Err() != nil || exchange == nil || review.Ticket == [16]byte{} ||
		review.Guest.Owner != permit.owner || review.Guest.Instance != permit.instance ||
		review.Revision != permit.revision || review.Release.digest() != permit.set {
		return false
	}
	release, e := json.MarshalIndent(review.Release, "", "  ")
	if e != nil || len(release) > 6144 {
		return false
	}
	// Never print the expected release digest. The administrator must
	// compare it with the independent review before entering the answer.
	prompt := fmt.Sprintf("隔离的 iStoreOS 24 来宾：一次性离线安装以下 13 项。不会启动服务或接网。未知结果禁止重试。\n实例 %x\n归属 %x\n启动 %x\n修订 %d\n会话 %x\n票号 %x\n配方 %s\n%s\n核对后输入一行 INSTALL <独立复核的64位清单摘要> %x，其他输入取消：\n",
		review.Guest.Instance, review.Guest.Owner, review.Guest.Boot, review.Revision, review.Guest.Session, review.Ticket, permit.recipe, release, nonce)
	got, e := exchange(ctx, prompt)
	return e == nil && ctx.Err() == nil && got == fmt.Sprintf("INSTALL %x %x\n", permit.set, nonce)
}
