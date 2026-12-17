package lxclocal

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"fnos-router/internal/lxcnic"
)

// The production entry point is a local foreground operator. No installer
// paths, mount commands, subordinate ID edits or automatic repairs.
type storageInitializer interface {
	trustParent(string) error
	assignGuest(*os.File, Mapping) error
}

func (systemHost) trustParent(root string) error {
	if root != base || os.Getgid() != 0 || os.Getegid() != 0 {
		return ErrInvalid
	}
	return trustedStorageFS(filepath.Dir(base))
}

func (systemHost) assignGuest(d *os.File, m Mapping) error {
	return d.Chown(-1, int(m.GIDBase))
}

// Publish only into an absent slot. The frozen Linux amd64 syscall
// package lacks SYS_RENAMEAT2 (x86-64 UAPI 316). Never fall back to a
// replacing rename, even if the underlying filesystem lacks support.
func publishStorage(parent *os.File, stage, dest string) error {
	if runtime.GOARCH != "amd64" || filepath.Base(stage) != stage || filepath.Base(dest) != dest {
		return ErrInvalid
	}
	a, e := syscall.BytePtrFromString(stage)
	b, f := syscall.BytePtrFromString(dest)
	if e != nil || f != nil {
		return ErrInvalid
	}
	const renameat2, noReplace = 316, 1
	_, _, errno := syscall.Syscall6(renameat2, parent.Fd(), uintptr(unsafe.Pointer(a)), parent.Fd(), uintptr(unsafe.Pointer(b)), noReplace, 0)
	runtime.KeepAlive(parent)
	if errno != 0 {
		return ErrPending
	}
	return nil
}

const initLease = ".initializing"

const dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func pinnedDir(f *os.File, path string, owner uint32, mode os.FileMode) bool {
	fi, err := f.Stat()
	now, e := os.Lstat(path)
	return err == nil && e == nil && os.SameFile(fi, now) && private(now, owner, os.ModeDir|mode) && noAttrs(path)
}

// The parent is a system directory. Look only at bounded entry names:
// a stray second guest tree must not be silently claimed or orphaned.
func (c *Client) initParent(parent *os.File, m Mapping, h storageInitializer) bool {
	path := filepath.Dir(c.root)
	if h.trustParent(c.root) != nil {
		return false
	}
	st, err := parent.Stat()
	now, e := os.Lstat(path)
	if err != nil || e != nil || !os.SameFile(st, now) || !now.IsDir() ||
		now.Sys().(*syscall.Stat_t).Uid != c.owner || now.Mode()&(os.ModeSetgid|0022) != 0 || !noAttrs(path) {
		return false
	}
	nic := filepath.Join(path, lxcnic.DirectoryName)
	for _, p := range []string{nic, c.root, c.guestDir(m)} {
		if c.host.unmounted(p) != nil {
			return false
		}
	}
	names, err := boundedNames(path, 4096)
	if err != nil || !absent(nic) {
		return false
	}
	// Leave room for our own permanent root and guest entries. Otherwise
	// rechecking the very same bound could fail halfway through installation.
	count := len(names)
	for _, p := range []string{c.root, c.guestDir(m)} {
		if absent(p) {
			count++
		}
	}
	if count > 4096 {
		return false
	}
	for _, name := range names {
		if strings.HasPrefix(name, filepath.Base(c.root)+"-guest-") && name != filepath.Base(c.guestDir(m)) {
			return false
		}
	}
	return true
}

// InitFreshStorage performs a one-time empty-store installation. The guest
// directory is an empty sibling, not a mount or a disk. Publish the complete
// native lease file last, under its own flock. Any interruption after mkdir
// is a hold, not permission to repair, retry or remove unidentified files.
func (c *Client) InitFreshStorage(ctx context.Context, m Mapping, confirm, current func() bool) (bool, error) {
	if c == nil || ctx == nil || !m.valid() || current == nil || confirm == nil || runtime.GOARCH != "amd64" {
		return false, ErrInvalid
	}
	h, ok := c.host.(storageInitializer)
	if !ok || h.trustParent(c.root) != nil {
		return false, ErrUnavailable
	}
	if ctx.Err() != nil || !current() {
		return false, ErrChanged
	}
	parent, err := os.OpenFile(filepath.Dir(c.root), dirFlags, 0)
	if err != nil {
		return false, ErrUnavailable
	}
	defer parent.Close()
	guest := c.guestDir(m)
	if !c.initParent(parent, m, h) {
		return false, ErrState
	}
	if !absent(c.root) {
		// Validate even an unchanged empty installation behind the lease.
		if err := c.CheckFreshSetup(ctx, m); err != nil {
			return false, err
		}
		return false, c.locked(ctx, func(ctx context.Context) error {
			if !current() || !c.initParent(parent, m, h) {
				return ErrChanged
			}
			return c.CheckFreshSetup(ctx, m)
		})
	}
	if !absent(guest) {
		return false, ErrState
	}
	if err := c.setupReady(ctx, m); err != nil {
		return false, err
	}
	if ctx.Err() != nil || !confirm() || ctx.Err() != nil || !current() || c.setupReady(ctx, m) != nil ||
		!c.initParent(parent, m, h) || !absent(guest) || !absent(c.root) || ctx.Err() != nil {
		return false, ErrChanged
	}
	// The permanent root itself is the exclusive reservation for all GID
	// choices. Never move it away: even a delayed contender cannot create a
	// second staging tree immediately after the winner publishes .lock.
	if err := syscall.Mkdirat(int(parent.Fd()), filepath.Base(c.root), 0700); err != nil {
		if err == syscall.EEXIST {
			return false, ErrBusy
		}
		return false, ErrState
	}
	if !c.installEmpty(ctx, m, h, parent, current) {
		return false, ErrPending
	}
	return true, nil
}

func openCreated(parent *os.File, path string) (*os.File, error) {
	fd, err := syscall.Openat(int(parent.Fd()), filepath.Base(path), dirFlags|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func (c *Client) installEmpty(ctx context.Context, m Mapping, h storageInitializer, parent *os.File, current func() bool) bool {
	root, err := openCreated(parent, c.root)
	if err != nil {
		return false
	}
	defer root.Close()
	valid := func() bool {
		return ctx.Err() == nil && c.initParent(parent, m, h) && pinnedDir(root, c.root, c.owner, 0700) && absent(filepath.Join(c.root, ".lock"))
	}
	if !valid() || parent.Sync() != nil {
		return false
	}
	for _, leaf := range []string{"prepared", "records", "instances", "reviews"} {
		if ctx.Err() != nil || syscall.Mkdirat(int(root.Fd()), leaf, 0700) != nil {
			return false
		}
		dir, err := openCreated(root, filepath.Join(c.root, leaf))
		if err != nil {
			return false
		}
		synced := dir.Sync() == nil
		if dir.Close() != nil || !synced {
			return false
		}
	}
	fd, err := syscall.Openat(int(root.Fd()), initLease, syscall.O_CREAT|syscall.O_EXCL|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return false
	}
	lock := os.NewFile(uintptr(fd), initLease)
	defer lock.Close()
	if syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) != nil || lock.Sync() != nil || root.Sync() != nil {
		return false
	}
	layout, e := c.freshMetadata(true)
	ls, err := lock.Stat()
	guest := c.guestDir(m)
	if e != nil || err != nil || layout.storage[4] != node(ls) || !current() || !valid() ||
		syscall.Mkdirat(int(parent.Fd()), filepath.Base(guest), 0700) != nil {
		return false
	}
	g, err := openCreated(parent, guest)
	if err != nil {
		return false
	}
	defer g.Close()
	before, err := g.Stat()
	if err != nil || !pinnedDir(g, guest, c.owner, 0700) || node(before).Dev != layout.storage[0].Dev ||
		c.host.unmounted(guest) != nil || ctx.Err() != nil || h.assignGuest(g, m) != nil {
		return false
	}
	assigned, e := g.Stat()
	_, entriesErr := boundedNames(guest, 0)
	if e != nil || entriesErr != nil || c.host.guestOwner(assigned).GIDBase != m.GIDBase ||
		!valid() || !pinnedDir(g, guest, c.owner, 0700) || ctx.Err() != nil ||
		g.Chmod(0710) != nil || g.Sync() != nil || parent.Sync() != nil {
		return false
	}
	if !current() || c.setupReady(ctx, m) != nil || !valid() || !pinnedDir(g, guest, c.owner, 0710) {
		return false
	}
	guestID, err := c.guestParent(m, "")
	check, e := c.freshMetadata(true)
	if err != nil || guestID != node(before) || e != nil || layout != check || !valid() ||
		ctx.Err() != nil || publishStorage(root, initLease, ".lock") != nil || root.Sync() != nil {
		return false
	}
	final, err := c.freshSetupLayout(m)
	return err == nil && final.storage == layout.storage && final.reviews == layout.reviews &&
		final.guest == guestID && pinnedDir(root, c.root, c.owner, 0700) && absent(filepath.Join(c.root, initLease)) &&
		c.initParent(parent, m, h) && current() && ctx.Err() == nil
}
