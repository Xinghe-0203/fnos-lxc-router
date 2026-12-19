package lxcseed

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"fnos-router/internal/downloads"
)

const (
	seedDir  = "fnos-router-lxc-seeds"
	stageDir = "fnos-router-lxc/prepared"
	dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
)

// Only local() constructs production locations. anchor is always "/" there.
// Neither paths nor administrative owners come from a request.
type locations struct {
	anchor string
	admin  owner
}

func owned(st os.FileInfo, id owner) bool {
	s := st.Sys().(*syscall.Stat_t)
	return s.Uid == id.uid && s.Gid == id.gid
}

func openAt(parent *os.File, name string, flags int, mode uint32) (*os.File, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return nil, ErrStage
	}
	fd, err := syscall.Openat(int(parent.Fd()), name, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, mode)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// Both downloads and readback require path-based operations. Linux's proc
// descriptor alias pins the already-open directory. Confirm procfs and inode;
// never use guest-controlled parent paths, even for link creation or lchown.
func fdName(d *os.File) (string, error) {
	name := "/proc/self/fd/" + strconv.FormatUint(uint64(d.Fd()), 10)
	var fs syscall.Statfs_t
	info, err := d.Stat()
	if err != nil || !info.IsDir() || syscall.Statfs("/proc/self/fd", &fs) != nil ||
		fs.Type != 0x9fa0 {
		return "", ErrStage
	}
	alias, err := os.Stat(name)
	if err != nil || !os.SameFile(info, alias) {
		return "", ErrStage
	}
	return name, nil
}

// Resolve from the trusted admin root one component at a time. No symlinks,
// group/world-writable ancestors, or permissive helper-private directories.
func (loc locations) directory(rel string) (*os.File, error) {
	d, err := os.OpenFile(loc.anchor, dirFlags, 0)
	if err != nil {
		return nil, ErrStage
	}
	for i, name := range strings.Split("var/lib/"+rel, "/") {
		info, err := d.Stat()
		if err != nil || !owned(info, loc.admin) || info.Mode()&^(os.ModeDir|0755) != 0 ||
			i >= 3 && info.Mode() != (os.ModeDir|0700) {
			d.Close()
			return nil, ErrStage
		}
		next, err := openAt(d, name, dirFlags, 0)
		d.Close()
		if err != nil {
			return nil, ErrStage
		}
		d = next
	}
	info, err := d.Stat()
	if err != nil || !owned(info, loc.admin) || info.Mode() != (os.ModeDir|0700) {
		d.Close()
		return nil, ErrStage
	}
	return d, nil
}

type identity struct {
	Dev, Ino     uint64
	Ctime, Mtime syscall.Timespec
}

func identityOf(s os.FileInfo) identity {
	st := s.Sys().(*syscall.Stat_t)
	return identity{uint64(st.Dev), uint64(st.Ino), st.Ctim, st.Mtim}
}

type sourceStamp struct{ dir, file identity }

func (loc locations) sourceStat(d *os.File) (string, sourceStamp, error) {
	name, err := fdName(d)
	if err != nil {
		return "", sourceStamp{}, ErrSeed
	}
	parent, err := d.Stat()
	if err != nil {
		return "", sourceStamp{}, ErrSeed
	}
	st, err := os.Lstat(name + "/" + sourceFile)
	if err != nil || !owned(st, loc.admin) || st.Mode() != 0400 || st.Size() != compressedSize ||
		st.Sys().(*syscall.Stat_t).Nlink != 1 || identityOf(st).Dev != identityOf(parent).Dev {
		return "", sourceStamp{}, ErrSeed
	}
	return name, sourceStamp{identityOf(parent), identityOf(st)}, nil
}

func (loc locations) sameSeed(want sourceStamp) bool {
	d, err := loc.directory(seedDir)
	if err != nil {
		return false
	}
	defer d.Close()
	_, got, err := loc.sourceStat(d)
	return err == nil && got == want
}

// Use the existing catalog's verified, no-follow FD. The private input
// snapshot is hashed again, so verification and parsing use the same bytes.
// No application cache, URL, latest tag or admin-supplied local slot.
func (loc locations) readSeed(ctx context.Context) ([]byte, sourceStamp, error) {
	d, err := loc.directory(seedDir)
	if err != nil {
		return nil, sourceStamp{}, ErrSeed
	}
	defer d.Close()
	name, stamp, err := loc.sourceStat(d)
	if err != nil {
		return nil, sourceStamp{}, ErrSeed
	}
	// "/." makes checkDir inspect the pinned directory, not its proc alias.
	f, err := downloads.New(name+"/.").OpenRootFS(ctx, artifact)
	if err != nil {
		if ctx.Err() != nil {
			return nil, sourceStamp{}, ctx.Err()
		}
		return nil, sourceStamp{}, ErrSeed
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || identityOf(opened) != stamp.file {
		return nil, sourceStamp{}, ErrSeed
	}
	data := make([]byte, compressedSize)
	if _, err = io.ReadFull(f, data); err != nil {
		return nil, sourceStamp{}, ErrSeed
	}
	var tail [1]byte
	if n, e := f.Read(tail[:]); n != 0 || e != io.EOF {
		return nil, sourceStamp{}, ErrSeed
	}
	now, err := f.Stat()
	if err != nil || identityOf(now) != stamp.file || !loc.sameSeed(stamp) || checksum(data) != SourceSHA256 {
		return nil, sourceStamp{}, ErrSeed
	}
	return data, stamp, ctx.Err()
}

// Restrict writes to a native scratch child, never a digest path or instance.
func (loc locations) fresh(root string) (*os.File, error) {
	parent := filepath.Dir(root)
	if filepath.Clean(root) != root || filepath.Base(root) != "rootfs" ||
		filepath.Dir(parent) != filepath.Join(loc.anchor, "var/lib", stageDir) {
		return nil, ErrStage
	}
	stage := filepath.Base(parent)
	prefix := ".preparing-"
	suffix, ok := strings.CutPrefix(stage, prefix)
	if !ok || len(suffix) == 0 || len(suffix) > 10 || strings.Trim(suffix, "0123456789") != "" {
		return nil, ErrStage
	}
	d, err := loc.directory(stageDir + "/" + stage + "/rootfs")
	if err != nil {
		return nil, ErrStage
	}
	names, err := d.Readdirnames(1)
	if err != io.EOF || len(names) != 0 {
		d.Close()
		return nil, ErrStage
	}
	if !loc.sameRoot(root, d) {
		d.Close()
		return nil, ErrStage
	}
	return d, nil
}

// Detect any swap of the staging entry before returning it to the runtime.
// The root itself changes ownership, so verify it by identity instead of
// accepting any path that happens to have the requested guest owner.
func (loc locations) sameRoot(root string, d *os.File) bool {
	stage := filepath.Base(filepath.Dir(root))
	parent, err := loc.directory(stageDir + "/" + stage)
	if err != nil {
		return false
	}
	defer parent.Close()
	names, err := parent.Readdirnames(2)
	if err != nil || len(names) != 1 || names[0] != "rootfs" {
		return false
	}
	entry, err := openAt(parent, "rootfs", dirFlags, 0)
	if err != nil {
		return false
	}
	defer entry.Close()
	actual, err := entry.Stat()
	if err != nil {
		return false
	}
	expected, err := d.Stat()
	return err == nil && os.SameFile(expected, actual)
}
