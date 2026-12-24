package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"fnos-router/internal/lxcroot"
)

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Only use on the private extracted tree, before the original directory is
// exchanged. Syncing the parent of an exchange alone does not persist all
// newly extracted file contents. Never follow links into the host.
func syncRestoredTree(ctx context.Context, root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return errors.New("恢复暂存区存在非预期的文件类型")
		}
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		return f.Sync()
	})
}

// The publication already crossed the atomic rename. Do not report a
// definitive failure that could prompt a second destructive operation.
type publishedError string

func (e publishedError) Error() string { return string(e) }

func archiveResult(a lxcroot.Archive, err error) lxcroot.Result {
	res := lxcroot.Result{OK: err == nil}
	if a.Name != "" {
		res.Archive = &a
	}
	if err != nil {
		var after publishedError
		res.Error = err.Error()
		res.Unconfirmed = errors.As(err, &after)
	}
	return res
}

// The packaged runtime is Linux x86-64. syscall lacks SYS_RENAMEAT2 on
// amd64. Never emulate no-replace or exchange with a check and rename.
const (
	noReplace = 1
	exchange  = 2
)

func atomicRename(from, to string, flags uintptr) error {
	if runtime.GOARCH != "amd64" || !filepath.IsAbs(from) || !filepath.IsAbs(to) || (flags != noReplace && flags != exchange) {
		return syscall.EINVAL
	}
	a, err := syscall.BytePtrFromString(from)
	if err != nil {
		return err
	}
	b, err := syscall.BytePtrFromString(to)
	if err != nil {
		return err
	}
	const renameat2 = 316
	_, _, errno := syscall.Syscall6(renameat2, 0, uintptr(unsafe.Pointer(a)), 0, uintptr(unsafe.Pointer(b)), flags, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
