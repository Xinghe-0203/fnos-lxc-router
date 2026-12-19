package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	directoryFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	pathFlags      = 0x200000 | syscall.O_NOFOLLOW | syscall.O_CLOEXEC // Linux O_PATH
	maxRecord      = 16 << 10
)

// All dynamically generated names are derived from validated lowercase
// hexadecimal identifiers or locally generated nonces. No positional paths.
type vault struct {
	path       string
	dir, spool *os.File
	mount      uint64
	files      []*input
}
type input struct {
	f      *os.File
	name   string
	before os.FileInfo
}

func proc(f *os.File) string             { return "/proc/self/fd/" + strconv.FormatUint(uint64(f.Fd()), 10) }
func (v *vault) name(leaf string) string { return proc(v.dir) + "/" + leaf }
func mountOf(f *os.File) uint64 {
	b, err := os.ReadFile("/proc/self/fdinfo/" + strconv.FormatUint(uint64(f.Fd()), 10))
	if err != nil || len(b) > 4096 {
		return 0
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if value, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
			if err == nil {
				return n
			}
		}
	}
	return 0
}
func (v *vault) sameMount(f *os.File) bool { return v.mount != 0 && mountOf(f) == v.mount }

func private(f *os.File, st os.FileInfo, mode os.FileMode) bool {
	u := st.Sys().(*syscall.Stat_t)
	if st.Mode() != mode || u.Uid != uint32(os.Geteuid()) || u.Gid != uint32(os.Getegid()) || (!st.IsDir() && u.Nlink != 1) {
		return false
	}
	count, _, e := syscall.Syscall(syscall.SYS_FLISTXATTR, f.Fd(), 0, 0)
	return e == 0 && count == 0
}
func (v *vault) close() {
	for _, x := range v.files {
		x.f.Close()
	}
	if v.spool != nil {
		v.spool.Close()
	}
	v.dir.Close()
}
func openVault(path string) (*vault, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, denied
	}
	dir, err := os.OpenFile("/", directoryFlags, 0)
	if err != nil {
		return nil, denied
	}
	for part := range strings.SplitSeq(path[1:], "/") {
		fd, e := syscall.Openat(int(dir.Fd()), part, directoryFlags, 0)
		dir.Close()
		if e != nil {
			return nil, denied
		}
		dir = os.NewFile(uintptr(fd), "operator-vault")
	}
	v := &vault{path: path, dir: dir, mount: mountOf(dir)}
	ok := false
	defer func() {
		if !ok {
			v.close()
		}
	}()
	v.spool, err = os.OpenFile(v.name("spool"), directoryFlags, 0)
	if err != nil || !v.sameMount(v.spool) || !v.stable() {
		return nil, denied
	}
	lock, err := v.open(".lock", 0600, 0)
	if err != nil || syscall.Flock(int(lock.f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil || !v.stable() {
		return nil, denied
	}
	if !v.absent(".pending") {
		return nil, pending
	}
	ok = true
	return v, nil
}
func (v *vault) absent(name string) bool { _, err := os.Lstat(v.name(name)); return os.IsNotExist(err) }
func unchanged(a, b os.FileInfo) bool {
	if b == nil || !os.SameFile(a, b) {
		return false
	}
	x, y := a.Sys().(*syscall.Stat_t), b.Sys().(*syscall.Stat_t)
	return a.Mode() == b.Mode() && x.Nlink == y.Nlink && x.Size == y.Size && x.Uid == y.Uid && x.Gid == y.Gid && x.Ctim == y.Ctim && x.Mtim == y.Mtim
}
func (v *vault) stable() bool {
	for _, p := range []struct {
		f    *os.File
		name string
	}{{v.dir, v.path}, {v.spool, v.name("spool")}} {
		st, err := p.f.Stat()
		if err != nil || !private(p.f, st, os.ModeDir|0700) {
			return false
		}
		live, err := os.Lstat(p.name)
		if err != nil || !os.SameFile(st, live) {
			return false
		}
	}
	for _, x := range v.files {
		st, err := x.f.Stat()
		if err != nil || !unchanged(x.before, st) {
			return false
		}
		named, err := os.Lstat(v.name(x.name))
		if err != nil || !unchanged(x.before, named) {
			return false
		}
	}
	return true
}
func (v *vault) open(name string, mode os.FileMode, max int64) (*input, error) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return nil, denied
	}
	fd, err := syscall.Openat(int(v.dir.Fd()), name, pathFlags, 0)
	if err != nil {
		return nil, denied
	}
	pinned := os.NewFile(uintptr(fd), "input-metadata")
	defer pinned.Close()
	st, err := pinned.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 0 || st.Size() > max || !v.sameMount(pinned) {
		return nil, denied
	}
	f, err := os.OpenFile(proc(pinned), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, denied
	}
	current, err := f.Stat()
	if err != nil || !unchanged(st, current) || !private(f, current, mode) {
		f.Close()
		return nil, denied
	}
	x := &input{f, name, st}
	v.files = append(v.files, x)
	return x, nil
}
func (v *vault) read(name string, max int64) ([]byte, error) {
	x, err := v.open(name, 0400, max)
	if err != nil {
		return nil, denied
	}
	b, err := io.ReadAll(io.LimitReader(x.f, max+1))
	if err != nil || int64(len(b)) != x.before.Size() || !v.stable() {
		clear(b)
		return nil, denied
	}
	return b, nil
}

// Include the exact local directories, lock and already-opened regular
// inputs. Replacing a key, request or archive with a byte-identical inode
// still invalidates the review. Never put raw host pins into a receipt.
func (v *vault) binding() (string, error) {
	type identity struct {
		Dev, Ino    uint64
		Csec, Cnsec int64
	}
	keys := make([]identity, 0, len(v.files)+2)
	for _, dir := range []*os.File{v.dir, v.spool} {
		st, err := dir.Stat()
		if err != nil {
			return "", denied
		}
		u := st.Sys().(*syscall.Stat_t)
		keys = append(keys, identity{Dev: uint64(u.Dev), Ino: u.Ino})
	}
	for _, in := range v.files {
		u := in.before.Sys().(*syscall.Stat_t)
		keys = append(keys, identity{uint64(u.Dev), u.Ino, u.Ctim.Sec, u.Ctim.Nsec})
	}
	if !v.stable() {
		return "", denied
	}
	return sum(encode(keys)), nil
}

const workspaceReserve = 64 << 20

func (v *vault) room(bytes int64, entries int) bool {
	var st syscall.Statfs_t
	if bytes < 0 || entries < 0 || syscall.Fstatfs(int(v.dir.Fd()), &st) != nil || st.Bsize <= 0 {
		return false
	}
	// Conservative minimum, not a reservation. The controller remains
	// fail-closed on quotas or ENOSPC. Btrfs can report no inode limit.
	n := bytes + workspaceReserve + int64(entries)*8192
	return st.Bavail >= uint64(n/st.Bsize+1) && (st.Files == 0 || st.Ffree >= uint64(entries+16))
}
func (v *vault) create(name string) (*os.File, error) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || !v.stable() {
		return nil, denied
	}
	fd, err := syscall.Openat(int(v.dir.Fd()), name, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0400)
	if err != nil {
		return nil, denied
	}
	f := os.NewFile(uintptr(fd), "new-private-record")
	st, err := f.Stat()
	if err != nil || !private(f, st, 0400) || !v.sameMount(f) {
		f.Close()
		return nil, denied
	}
	return f, nil
}
func (v *vault) record(name string, b []byte) error {
	if len(b) == 0 || len(b) > maxRecord {
		return denied
	}
	f, err := v.create(name)
	if err != nil {
		return err
	}
	n, writeErr := f.Write(b)
	syncErr := f.Sync()
	closeErr := f.Close()
	if n != len(b) || writeErr != nil || syncErr != nil || closeErr != nil || v.dir.Sync() != nil {
		return denied
	}
	got, err := v.read(name, maxRecord)
	if err != nil || !bytes.Equal(b, got) {
		return denied
	}
	return nil
}

func syscallUnlink(dir *os.File, leaf string) error { return syscall.Unlinkat(int(dir.Fd()), leaf) }
