package lxcportable

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"fnos-router/internal/lxcattrs"
	"fnos-router/internal/lxclinks"
)

const (
	linuxOPath     = 0x200000
	directoryFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
)

func procfd(f *os.File) string { return "/proc/self/fd/" + strconv.FormatUint(uint64(f.Fd()), 10) }

// Bind mounts can share st_dev. Require a positive, equal mount ID for every
// descriptor as well, including the rootfs directory versus its parent.
func mountID(f *os.File) (uint64, error) {
	id, ok := lxclinks.MountID(f)
	if !ok {
		return 0, ErrTree
	}
	return id, nil
}

// Host directories, brand-new staging and symlinks accept no attributes.
// Linux llistxattr does not follow a guest symlink.
func noAttrs(p string) bool {
	b, err := syscall.BytePtrFromString(p)
	if err != nil {
		return false
	}
	n, _, errno := syscall.Syscall(syscall.SYS_LLISTXATTR, uintptr(unsafe.Pointer(b)), 0, 0)
	return errno == 0 && n == 0
}

// Walk each helper-owned component with O_NOFOLLOW. A path check followed
// by reopening an absolute path would allow a symlink swap in between.
func openStaticDir(p string) (*os.File, error) {
	if p == "/" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return nil, ErrTree
	}
	f, err := os.OpenFile("/", directoryFlags, 0)
	if err != nil {
		return nil, ErrTree
	}
	for part := range strings.SplitSeq(p[1:], "/") {
		fd, openErr := syscall.Openat(int(f.Fd()), part, directoryFlags, 0)
		f.Close()
		if openErr != nil {
			return nil, ErrTree
		}
		f = os.NewFile(uintptr(fd), "private-directory")
	}
	return f, nil
}

func localFS(f *os.File) bool {
	var stat syscall.Statfs_t
	if syscall.Fstatfs(int(f.Fd()), &stat) != nil {
		return false
	}
	switch uint32(stat.Type) {
	case 0xef53, 0x9123683e, 0x58465342, 0x794c7630, 0x01021994: // ext, btrfs, XFS, overlayfs, tmpfs
		return true
	}
	return false
}

// The helper holds the native lifecycle lock. A shifted, already-registered
// guest is *only* an export source. No export directory is an import stage.
type diskPolicy func(root string, outer, parent, tree os.FileInfo) bool

func privateRoot(root string, _, parent, _ os.FileInfo) bool {
	return filepath.Base(root) == "rootfs" && privateDir(parent)
}

func shiftedRoot(id string) diskPolicy {
	return func(root string, outer, parent, tree os.FileInfo) bool {
		o, ok1 := outer.Sys().(*syscall.Stat_t)
		p, ok2 := parent.Sys().(*syscall.Stat_t)
		t, ok3 := tree.Sys().(*syscall.Stat_t)
		if !ok1 || !ok2 || !ok3 || !validHex(id, 32) || o.Uid != 0 || !outer.IsDir() || outer.Mode().Perm()&0022 != 0 {
			return false
		}
		if p.Uid != 0 || p.Gid != t.Gid || parent.Mode() != os.ModeDir|0710 || !tree.IsDir() || !(Mapping{t.Uid, t.Gid}).valid() {
			return false
		}
		return root == "/var/lib/fnos-router-lxc-guest-"+strconv.FormatUint(uint64(t.Gid), 10)+"/"+id
	}
}

func diskRoot(root string, policy diskPolicy) (*os.File, uint64, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || policy == nil {
		return nil, 0, ErrTree
	}
	outer, err := openStaticDir(filepath.Dir(filepath.Dir(root)))
	if err != nil {
		return nil, 0, ErrTree
	}
	defer outer.Close()
	outerMount, err := mountID(outer)
	oi, statErr := outer.Stat()
	if err != nil || statErr != nil {
		return nil, 0, ErrTree
	}
	pfd, err := syscall.Openat(int(outer.Fd()), filepath.Base(filepath.Dir(root)), directoryFlags, 0)
	if err != nil {
		return nil, 0, ErrTree
	}
	parent := os.NewFile(uintptr(pfd), "guest-parent")
	defer parent.Close()
	pi, err := parent.Stat()
	if err != nil || !noAttrs(procfd(parent)+"/.") {
		return nil, 0, ErrOwner
	}
	mount, err := mountID(parent)
	if err != nil || outerMount != mount || oi.Sys().(*syscall.Stat_t).Dev != pi.Sys().(*syscall.Stat_t).Dev {
		return nil, 0, ErrTree
	}
	fd, err := syscall.Openat(int(parent.Fd()), filepath.Base(root), directoryFlags, 0)
	if err != nil {
		return nil, 0, ErrTree
	}
	f := os.NewFile(uintptr(fd), "rootfs")
	actual, err := mountID(f)
	st, statErr := f.Stat()
	if err != nil || actual != mount || statErr != nil || st.Sys().(*syscall.Stat_t).Dev != pi.Sys().(*syscall.Stat_t).Dev ||
		!localFS(f) {
		f.Close()
		return nil, 0, ErrTree
	}
	if !policy(root, oi, pi, st) {
		f.Close()
		return nil, 0, ErrOwner
	}
	return f, mount, nil
}

func unchanged(before, after os.FileInfo) bool {
	if after == nil || !os.SameFile(before, after) {
		return false
	}
	a, b := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
	return a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Ctim == b.Ctim && a.Mtim == b.Mtim
}

type scanner struct {
	ctx            context.Context
	tree           inventory
	root           *os.File
	links          lxclinks.Tracker
	mapping        Mapping
	mount, device  uint64
	writer         *tar.Writer
	entries, names int
}

func writeTree(ctx context.Context, root string, base Manifest, limit int64, dst io.Writer, check func(Mapping) error, policy diskPolicy) (Manifest, error) {
	f, mount, err := diskRoot(root, policy)
	if err != nil {
		return Manifest{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Manifest{}, ErrTree
	}
	stat := st.Sys().(*syscall.Stat_t)
	mapping := Mapping{stat.Uid, stat.Gid}
	if err = check(mapping); err != nil {
		return Manifest{}, err
	}
	hash := sha256.New()
	w := &sink{ctx, io.MultiWriter(dst, hash), limit}
	tw := tar.NewWriter(w)
	scan := scanner{ctx: ctx, root: f, mapping: mapping, mount: mount, device: uint64(stat.Dev), writer: tw}
	if err := scan.visit(f, root, ".", st, ""); err != nil {
		return Manifest{}, err
	}
	if !scan.links.Complete(ctx, f) {
		return Manifest{}, fail(ctx, ErrTree)
	}
	if err := scan.tree.complete(ctx); err != nil {
		return Manifest{}, err
	}
	if err := tw.Close(); err != nil {
		return Manifest{}, err
	}
	base.SHA256 = hex.EncodeToString(hash.Sum(nil))
	base.TarBytes = limit - w.left
	base.Entries = len(scan.tree.nodes)
	base.Hardlinks = scan.tree.hardlinks
	base.UserAttrs = scan.tree.attrs.Count
	base.DataBytes = scan.tree.bytes
	return base, nil
}

// f is a directory/regular file reopened by pinned FD, or an O_PATH descriptor
// for a symlink or alias. Disk names are always relative to a pinned parent.
func (s *scanner) visit(f *os.File, disk, name string, before os.FileInfo, hardTarget string) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	st := before.Sys().(*syscall.Stat_t)
	if uint64(st.Dev) != s.device || st.Uid-s.mapping.UIDBase >= 65536 || st.Gid-s.mapping.GIDBase >= 65536 {
		return ErrTree
	}
	mode := int64(st.Mode & 07777)
	var kind byte
	var size int64
	var link string
	switch {
	case before.IsDir():
		kind = tar.TypeDir
	case before.Mode().IsRegular() && hardTarget != "":
		kind = tar.TypeLink
		link = hardTarget
	case before.Mode().IsRegular():
		kind = tar.TypeReg
		size = before.Size()
	case before.Mode()&os.ModeSymlink != 0 && st.Nlink == 1:
		kind = tar.TypeSymlink
		var err error
		link, err = os.Readlink(disk)
		if err != nil {
			return ErrTree
		}
	default:
		return ErrTree
	}
	h := entry(name, kind, size, mode, int(st.Uid-s.mapping.UIDBase), int(st.Gid-s.mapping.GIDBase), before.ModTime(), link)
	// The first data member carries all metadata for a closed hard-link
	// group. Its aliases are O_PATH handles, not separately writable inodes.
	if kind == tar.TypeReg || kind == tar.TypeDir {
		record, ok := lxcattrs.Read(f)
		if !ok {
			return ErrTree
		}
		if record != "" {
			h.PAXRecords = map[string]string{lxcattrs.PAXKey: record}
		}
	}
	if err := s.tree.observe(h); err != nil {
		return err
	}
	if err := s.writer.WriteHeader(h); err != nil {
		return err
	}
	if kind == tar.TypeReg {
		if _, err := io.CopyN(s.writer, reader{s.ctx, f}, size); err != nil {
			return err
		}
	} else if kind == tar.TypeDir {
		if err := s.walk(f, name); err != nil {
			return err
		}
	}
	after, err := os.Lstat(disk)
	if err != nil || !unchanged(before, after) {
		return ErrTree
	}
	return s.ctx.Err()
}

func (s *scanner) walk(dir *os.File, name string) error {
	var names []string
	for {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		batch, err := dir.Readdirnames(128)
		for _, leaf := range batch {
			s.entries++
			s.names += len(leaf)
			if s.entries >= maxEntries || s.names > maxNames {
				return ErrLimit
			}
			names = append(names, leaf)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return ErrTree
		}
	}
	slices.Sort(names)
	for _, leaf := range names {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		child := leaf
		if name != "." {
			child = name + "/" + leaf
		}
		if !validName(child) || leaf == "." || leaf == ".." || strings.Contains(leaf, "/") {
			return ErrTree
		}
		disk := procfd(dir) + "/" + leaf
		// Pin without opening for data first: even a racing FIFO or device
		// replacement must not be opened for read. Never follow a link.
		fd, err := syscall.Openat(int(dir.Fd()), leaf, linuxOPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return ErrTree
		}
		pinned := os.NewFile(uintptr(fd), "pinned-entry")
		st, err := pinned.Stat()
		mount, merr := mountID(pinned)
		if err != nil || merr != nil || mount != s.mount || uint64(st.Sys().(*syscall.Stat_t).Dev) != s.device ||
			st.Mode()&os.ModeSymlink != 0 && !noAttrs(disk) {
			pinned.Close()
			return ErrTree
		}
		var hardTarget string
		if st.Mode().IsRegular() {
			var ok bool
			hardTarget, ok = s.links.Observe(s.ctx, s.root, child, st)
			if !ok {
				pinned.Close()
				return fail(s.ctx, ErrTree)
			}
		}
		if st.Mode()&os.ModeSymlink != 0 || hardTarget != "" {
			err = s.visit(pinned, disk, child, st, hardTarget)
			pinned.Close()
		} else {
			if !st.IsDir() && !st.Mode().IsRegular() {
				pinned.Close()
				return ErrTree
			}
			flags := os.O_RDONLY | syscall.O_NONBLOCK
			if st.IsDir() {
				flags |= syscall.O_DIRECTORY
			}
			f, openErr := os.OpenFile(procfd(pinned), flags, 0)
			pinned.Close()
			if openErr != nil {
				return ErrTree
			}
			actual, statErr := f.Stat()
			if statErr != nil || !unchanged(st, actual) {
				f.Close()
				return ErrTree
			}
			err = s.visit(f, disk, child, st, "")
			f.Close()
		}
		runtime.KeepAlive(dir)
		if err != nil {
			return err
		}
	}
	return nil
}
