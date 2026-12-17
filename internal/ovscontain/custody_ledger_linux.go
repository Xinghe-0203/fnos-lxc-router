package ovscontain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"syscall"
)

// A dedicated, already-held, private directory for THIS guard round. The
// independent registry rechecks ownership of its original name and mount.
// The only operation here consumes a nonce, never reads a previous grant,
// replaces an existing record, cleans up or opens a caller-selected path.
type custodyLedger struct {
	directory *os.File
	identity  node
}

func (l custodyLedger) hold(use func(int) bool) bool {
	if l.directory == nil || l.identity.Device == 0 || l.identity.Inode == 0 {
		return false
	}
	raw, err := l.directory.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		valid := func() bool {
			var s syscall.Stat_t
			flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
			return fd >= 3 && e == 0 && flags&syscall.FD_CLOEXEC != 0 &&
				syscall.Fstat(int(fd), &s) == nil && s.Mode == syscall.S_IFDIR|0700 && s.Nlink > 0 &&
				s.Uid == uint32(os.Geteuid()) && (node{uint64(s.Dev), s.Ino}) == l.identity
		}
		ok = valid() && use(int(fd)) && valid()
	})
	return err == nil && ok
}

func (l custodyLedger) consume(ctx context.Context, nonce, challenge [32]byte) bool {
	if ctx == nil || ctx.Err() != nil || nonce == [32]byte{} || challenge == [32]byte{} {
		return false
	}
	// Deliberately not scoped by role, PID or query digest: neither actor
	// may use the other's nonce. The directory itself is pinned per round.
	h := sha256.Sum256(append([]byte("fnos-guard-nonce/v1\x00"), nonce[:]...))
	name := hex.EncodeToString(h[:])
	return l.hold(func(dir int) bool {
		if ctx.Err() != nil {
			return false
		}
		const flags = syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
		fd, err := syscall.Openat(dir, name, flags|syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
		if err != nil {
			return false
		}
		defer syscall.Close(fd)
		var st syscall.Stat_t
		n, err := syscall.Write(fd, challenge[:])
		if err != nil || n != len(challenge) || syscall.Fsync(fd) != nil || syscall.Fsync(dir) != nil ||
			syscall.Fstat(fd, &st) != nil || st.Mode != syscall.S_IFREG|0600 || st.Size != 32 || st.Nlink != 1 ||
			st.Uid != uint32(os.Geteuid()) || uint64(st.Dev) != l.identity.Device || ctx.Err() != nil {
			return false
		}
		other, err := syscall.Openat(dir, name, flags|syscall.O_RDONLY, 0)
		if err != nil {
			return false
		}
		defer syscall.Close(other)
		var got [33]byte
		var after syscall.Stat_t
		n, err = syscall.Read(other, got[:])
		return err == nil && n == 32 && [32]byte(got[:32]) == challenge && syscall.Fstat(other, &after) == nil &&
			after.Dev == st.Dev && after.Ino == st.Ino && after.Nlink == 1 && after.Ctim == st.Ctim && ctx.Err() == nil
	})
}
