package lxcportable

import (
	"archive/tar"
	"context"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"fnos-router/internal/lxcattrs"
	"fnos-router/internal/lxcsync"
)

// The caller holds one exclusive native-LXC lease and supplies a private,
// fresh staging root. Retain only ancestors and one bounded sync batch.
// Never resolve an archive path or link relative to the host root.
type frame struct {
	dir *os.File
	h   *tar.Header
}
type stageWriter struct {
	root    *os.File
	mapping Mapping
	stack   []frame
	mount   uint64
	files   map[string]stagePin
	pending lxcsync.Batch
}

func populate(ctx context.Context, root string, f *os.File, m Manifest, mapping Mapping) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d, mount, err := diskRoot(root, privateRoot)
	if err != nil {
		return err
	}
	defer d.Close()
	st, err := d.Stat()
	if err != nil || !privateDir(st) || !noAttrs(procfd(d)+"/.") {
		return ErrStage
	}
	if names, err := d.Readdirnames(1); err != io.EOF || len(names) != 0 {
		return ErrStage
	}
	w := stageWriter{root: d, mapping: mapping, mount: mount}
	if m.Hardlinks > 0 {
		w.files = make(map[string]stagePin)
	}
	defer w.close()
	if err := readTree(ctx, f, m, &w); err != nil {
		return err
	}
	// Re-read the actual on-disk, shifted tree before the controller can
	// promote it. This also detects timestamp truncation, unexpected metadata,
	// an incomplete write or an unexpected extra file in staging.
	check := func(seen Mapping) error {
		if seen != mapping {
			return ErrOwner
		}
		return nil
	}
	got, err := writeTree(ctx, root, m, m.TarBytes, io.Discard, check, privateRoot)
	if err != nil || got != m {
		return fail(ctx, ErrStage)
	}
	return ctx.Err()
}

func (w *stageWriter) close() {
	w.pending.Discard()
	for _, frame := range w.stack {
		if frame.dir != w.root {
			frame.dir.Close()
		}
	}
}

// Linux utimensat with AT_SYMLINK_NOFOLLOW retains nanoseconds without
// touching an absolute guest symlink target. atime is deliberately not copied.
func mtime(dir *os.File, leaf string, h *tar.Header) error {
	p, err := syscall.BytePtrFromString(leaf)
	if err != nil {
		return ErrStage
	}
	const atSymlinkNoFollow = 0x100
	const utimeOmit = 0x3ffffffe
	times := [2]syscall.Timespec{{Nsec: utimeOmit}, syscall.NsecToTimespec(h.ModTime.UnixNano())}
	_, _, errno := syscall.Syscall6(syscall.SYS_UTIMENSAT, dir.Fd(), uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&times[0])), atSymlinkNoFollow, 0, 0)
	runtime.KeepAlive(dir)
	if errno != 0 {
		return ErrStage
	}
	return nil
}

func (w *stageWriter) metadata(f, dir *os.File, leaf string, h *tar.Header) error {
	// Apply only while the new helper-owned inode is private and writable.
	// We never set attributes on symlinks or through hard-link aliases.
	if record, present := h.PAXRecords[lxcattrs.PAXKey]; present {
		if f == nil || h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir || !lxcattrs.Create(f, record) {
			return ErrStage
		}
	}
	uid, gid := int(w.mapping.UIDBase)+h.Uid, int(w.mapping.GIDBase)+h.Gid
	if uid != os.Geteuid() || gid != os.Getegid() {
		if f == nil {
			if os.Lchown(procfd(dir)+"/"+leaf, uid, gid) != nil {
				return ErrStage
			}
		} else if f.Chown(uid, gid) != nil {
			return ErrStage
		}
	}
	if f != nil {
		mode := fs.FileMode(h.Mode & 0777)
		if h.Mode&01000 != 0 {
			mode |= fs.ModeSticky
		}
		if f.Chmod(mode) != nil {
			return ErrStage
		}
	}
	if mtime(dir, leaf, h) != nil {
		return ErrStage
	}
	return nil
}

func (w *stageWriter) pop(ctx context.Context) error {
	top := w.stack[len(w.stack)-1]
	w.stack = w.stack[:len(w.stack)-1]
	if err := w.metadata(top.dir, top.dir, ".", top.h); err != nil {
		if top.dir != w.root {
			top.dir.Close()
		}
		return err
	}
	if top.dir == w.root {
		if w.pending.Flush(ctx) != nil || w.root.Sync() != nil {
			return fail(ctx, ErrStage)
		}
	} else if w.pending.Queue(ctx, top.dir) != nil {
		return fail(ctx, ErrStage)
	}
	return nil
}

func (w *stageWriter) finish(ctx context.Context) error {
	for len(w.stack) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := w.pop(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (w *stageWriter) put(ctx context.Context, h *tar.Header, src io.Reader, canonical io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.Name == "." {
		if len(w.stack) != 0 {
			return ErrStage
		}
		w.stack = append(w.stack, frame{w.root, h})
		return nil
	}
	parent, leaf := path.Dir(h.Name), path.Base(h.Name)
	for len(w.stack) > 0 && w.stack[len(w.stack)-1].h.Name != parent {
		if err := w.pop(ctx); err != nil {
			return err
		}
	}
	if len(w.stack) == 0 {
		return ErrStage
	}
	dir := w.stack[len(w.stack)-1].dir
	switch h.Typeflag {
	case tar.TypeDir:
		if syscall.Mkdirat(int(dir.Fd()), leaf, 0700) != nil {
			return ErrStage
		}
		fd, err := syscall.Openat(int(dir.Fd()), leaf, directoryFlags, 0)
		if err != nil {
			return ErrStage
		}
		w.stack = append(w.stack, frame{os.NewFile(uintptr(fd), "stage-dir"), h})
	case tar.TypeSymlink:
		if os.Symlink(h.Linkname, procfd(dir)+"/"+leaf) != nil {
			return ErrStage
		}
		if err := w.metadata(nil, dir, leaf, h); err != nil {
			return err
		}
	case tar.TypeLink:
		// An alias never writes data, ownership, mode or time to its target.
		return w.hardlink(ctx, dir, leaf, h)
	case tar.TypeReg:
		fd, err := syscall.Openat(int(dir.Fd()), leaf, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return ErrStage
		}
		file := os.NewFile(uintptr(fd), "stage-file")
		_, err = io.CopyN(io.MultiWriter(canonical, file), reader{ctx, src}, h.Size)
		if err == nil {
			err = w.metadata(file, dir, leaf, h)
		}
		if err == nil && w.files != nil {
			st, e := file.Stat()
			if e != nil || !st.Mode().IsRegular() || st.Size() != h.Size || st.Sys().(*syscall.Stat_t).Nlink != 1 {
				err = ErrStage
			} else {
				w.files[strings.Clone(h.Name)] = pinRegular(st)
			}
		}
		if err != nil || h.Size > 0 && startWriteback(file) != nil {
			file.Close()
			return fail(ctx, ErrStage)
		}
		if w.pending.Queue(ctx, file) != nil {
			return fail(ctx, ErrStage)
		}
	default:
		return ErrTree
	}
	return ctx.Err()
}
