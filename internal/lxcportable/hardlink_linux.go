package lxcportable

import (
	"archive/tar"
	"context"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// Remember identity, not descriptors, for large archives. A changed ctime
// or link count is legitimate only across our own successful linkat call.
type stagePin struct {
	dev, ino, links uint64
	size            int64
	changed         syscall.Timespec
}

func pinRegular(f os.FileInfo) stagePin {
	s := f.Sys().(*syscall.Stat_t)
	return stagePin{uint64(s.Dev), uint64(s.Ino), uint64(s.Nlink), s.Size, s.Ctim}
}

// Pin an already materialized original. The input was checked against the
// exact archive inventory; even so, never follow a guest name or mount.
func (w *stageWriter) openOriginal(ctx context.Context, name string) (*os.File, error) {
	if !validName(name) || name == "." {
		return nil, ErrStage
	}
	f := w.root
	for part := range strings.SplitSeq(name, "/") {
		fd, err := syscall.Openat(int(f.Fd()), part, linuxOPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if f != w.root {
			f.Close()
		}
		if err != nil {
			return nil, ErrStage
		}
		f = os.NewFile(uintptr(fd), "staged-original")
		mount, err := mountID(f)
		if err != nil || mount != w.mount || ctx.Err() != nil {
			f.Close()
			return nil, fail(ctx, ErrStage)
		}
	}
	return f, nil
}

func (w *stageWriter) hardlink(ctx context.Context, dir *os.File, leaf string, h *tar.Header) error {
	want, ok := w.files[h.Linkname]
	if !ok || h.Size != 0 || !validName(leaf) || leaf == "." || strings.Contains(leaf, "/") {
		return ErrStage
	}
	src, err := w.openOriginal(ctx, h.Linkname)
	if err != nil {
		return err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil || !st.Mode().IsRegular() || pinRegular(st) != want ||
		int64(st.Mode()) != h.Mode || !st.ModTime().Equal(h.ModTime) {
		return ErrStage
	}
	meta := st.Sys().(*syscall.Stat_t)
	if int(meta.Uid) != int(w.mapping.UIDBase)+h.Uid || int(meta.Gid) != int(w.mapping.GIDBase)+h.Gid {
		return ErrStage
	}
	if mount, err := mountID(dir); err != nil || mount != w.mount {
		return ErrStage
	}

	// AT_SYMLINK_FOLLOW applies solely to the kernel's descriptor reference
	// for the pinned regular inode above, never to a guest-supplied path.
	// Unlike AT_EMPTY_PATH, this also works in an unprivileged offline test.
	ref, err := syscall.BytePtrFromString(procfd(src))
	if err != nil {
		return ErrStage
	}
	dst, err := syscall.BytePtrFromString(leaf)
	if err != nil || ctx.Err() != nil {
		return fail(ctx, ErrStage)
	}
	const atSymlinkFollow = 0x400
	_, _, errno := syscall.Syscall6(syscall.SYS_LINKAT, w.root.Fd(), uintptr(unsafe.Pointer(ref)), dir.Fd(), uintptr(unsafe.Pointer(dst)), atSymlinkFollow, 0)
	runtime.KeepAlive(w.root)
	if errno != 0 {
		return ErrStage
	} // in particular never replace or copy on failure
	after, err := src.Stat()
	now, statErr := os.Lstat(procfd(dir) + "/" + leaf)
	runtime.KeepAlive(dir)
	if err != nil || statErr != nil || !unchanged(after, now) || !os.SameFile(st, after) ||
		st.Mode() != after.Mode() || st.Size() != after.Size() || !st.ModTime().Equal(after.ModTime()) {
		return ErrStage
	}
	next := after.Sys().(*syscall.Stat_t)
	if uint64(next.Nlink) != want.links+1 || next.Uid != meta.Uid || next.Gid != meta.Gid {
		return ErrStage
	}
	w.files[h.Linkname] = pinRegular(after)
	return ctx.Err()
}
