package lxcseed

import (
	"context"
	"io"
	"maps"
	"os"
	"path"
	"runtime"
	"slices"
	"syscall"
	"unsafe"
)

const atSymlinkNofollow = 0x100 // Linux AT_SYMLINK_NOFOLLOW

// Preserve the fixed vendor mtime on links too. syscall.UtimesNano follows
// symlinks. Use utimensat on a pinned dirfd plus a SINGLE component instead.
func setMtime(d *os.File, name string) error {
	if name != "." && (!cleanName(name) || path.Base(name) != name) {
		return ErrStage
	}
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return ErrStage
	}
	times := [2]syscall.Timespec{{Sec: modified}, {Sec: modified}}
	_, _, e := syscall.Syscall6(syscall.SYS_UTIMENSAT, d.Fd(), uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&times[0])), atSymlinkNofollow, 0, 0)
	runtime.KeepAlive(d)
	if e != 0 {
		return ErrStage
	}
	return nil
}

type directory struct {
	f        *os.File
	alias    string
	children []string
}

func pin(d *os.File) (*directory, error) {
	alias, err := fdName(d)
	if err != nil {
		d.Close()
		return nil, ErrStage
	}
	return &directory{f: d, alias: alias}, nil
}

func (d *directory) mkdir(name string) (*directory, error) {
	if syscall.Mkdirat(int(d.f.Fd()), name, 0700) != nil {
		return nil, ErrStage
	}
	f, err := openAt(d.f, name, dirFlags, 0)
	if err != nil {
		return nil, ErrStage
	}
	return pin(f)
}

func (d *directory) put(name string, n node, target owner) error {
	f, err := openAt(d.f, name, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY, 0600)
	if err != nil {
		return ErrStage
	}
	count, err := f.Write(n.data)
	if err != nil || count != len(n.data) || f.Chown(int(target.uid), int(target.gid)) != nil ||
		f.Chmod(os.FileMode(n.mode)) != nil || setMtime(d.f, name) != nil || f.Sync() != nil {
		f.Close()
		return ErrStage
	}
	if f.Close() != nil {
		return ErrStage
	}
	return nil
}

func (d *directory) link(name string, n node, target owner) error {
	if os.Symlink(string(n.data), d.alias+"/"+name) != nil ||
		syscall.Fchownat(int(d.f.Fd()), name, int(target.uid), int(target.gid), atSymlinkNofollow) != nil ||
		setMtime(d.f, name) != nil {
		return ErrStage
	}
	return nil
}

// Check for extra and missing entries, including additions concurrent with
// the write. Use a separate directory description (fresh previously read it).
func (d *directory) matches() bool {
	f, err := os.OpenFile(d.alias+"/.", dirFlags, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	names, err := f.Readdirnames(len(d.children) + 1)
	if err != nil && err != io.EOF {
		return false
	}
	slices.Sort(names)
	slices.Sort(d.children)
	return slices.Equal(names, d.children)
}

func memberOK(f os.FileInfo, n node, target owner, dev uint64) bool {
	if !owned(f, target) || identityOf(f).Dev != dev ||
		f.ModTime().Unix() != modified || f.ModTime().Nanosecond() != 0 {
		return false
	}
	want := os.FileMode(n.mode)
	if n.kind == "dir" {
		return f.Mode() == os.ModeDir|want
	}
	if n.kind == "link" {
		want |= os.ModeSymlink
	}
	return f.Mode() == want && f.Size() == int64(len(n.data)) && f.Sys().(*syscall.Stat_t).Nlink == 1
}

func (d *directory) readback(name string, n node, target owner, dev uint64, child *directory) bool {
	file := d.alias + "/" + name
	info, err := os.Lstat(file)
	if err != nil || !memberOK(info, n, target, dev) {
		return false
	}
	switch n.kind {
	case "dir":
		st, e := child.f.Stat()
		if e != nil || !os.SameFile(info, st) || !child.matches() {
			return false
		}
	case "link":
		link, e := os.Readlink(file)
		if e != nil || link != string(n.data) {
			return false
		}
	case "file":
		f, e := openAt(d.f, name, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
		if e != nil {
			return false
		}
		defer f.Close()
		st, e := f.Stat()
		if e != nil || identityOf(info) != identityOf(st) {
			return false
		}
		b, e := io.ReadAll(io.LimitReader(f, int64(len(n.data))+1))
		if e != nil || !slices.Equal(b, n.data) {
			return false
		}
	default:
		return false
	}
	still, err := os.Lstat(file)
	return err == nil && identityOf(info) == identityOf(still)
}

// All members of this particular source are owned by 0:0. The mapping
// lease must be active before assigning ANY mapped owner. The private stage
// parent remains inaccessible to the mapped guest throughout.
func (loc locations) materialize(ctx context.Context, root string, t tree, target owner) (err error) {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !validGraph(t) || len(t) > entries {
		return ErrStage
	}
	d, err := loc.fresh(root)
	if err != nil {
		return err
	}
	top, err := pin(d)
	if err != nil {
		return err
	}
	dirs := map[string]*directory{".": top}
	defer func() {
		for _, dir := range dirs {
			if e := dir.f.Close(); e != nil && err == nil {
				err = ErrStage
			}
		}
	}()
	st, err := top.f.Stat()
	if err != nil {
		return ErrStage
	}
	dev := identityOf(st).Dev
	names := slices.Sorted(maps.Keys(t))
	// First create all real directories and files exclusively. Every
	// parent is a previously opened directory fd, never a path from tar.
	for _, name := range names {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if name == "." {
			continue
		}
		parent, leaf := dirs[path.Dir(name)], path.Base(name)
		if parent == nil {
			return ErrStage
		}
		parent.children = append(parent.children, leaf)
		n := t[name]
		switch n.kind {
		case "dir":
			child, e := parent.mkdir(leaf)
			if e != nil {
				return e
			}
			dirs[name] = child
		case "file":
			if e := parent.put(leaf, n, target); e != nil {
				return e
			}
		case "link": // create only after the last file
		default:
			return ErrStage
		}
	}
	for _, name := range names {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if n := t[name]; n.kind == "link" {
			if err = dirs[path.Dir(name)].link(path.Base(name), n, target); err != nil {
				return err
			}
		}
	}
	// Finalize directories after their children. Do not change the private
	// parent of rootfs. The caller independently seals the entire tree.
	for i := len(names) - 1; i >= 0; i-- {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		name := names[i]
		if child := dirs[name]; child != nil {
			f := child.f
			if f.Chown(int(target.uid), int(target.gid)) != nil || f.Chmod(os.FileMode(t[name].mode)) != nil ||
				setMtime(f, ".") != nil || f.Sync() != nil {
				return ErrStage
			}
		}
		if !dirs[path.Dir(name)].readback(path.Base(name), t[name], target, dev, dirs[name]) {
			return ErrStage
		}
	}
	if !loc.sameRoot(root, top.f) {
		return ErrStage
	}
	return ctx.Err()
}
