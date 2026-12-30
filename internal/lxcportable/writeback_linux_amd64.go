package lxcportable

import (
	"os"
	"runtime"
	"syscall"
)

// Request asynchronous writeback on the supported x86 NAS. Do not wait here
// or clear writeback errors. The very same descriptor still goes through
// fsync and close before readback, including on unsupported filesystems.
func startWriteback(f *os.File) error {
	const syncFileRangeWrite = 2
	err := syscall.SyncFileRange(int(f.Fd()), 0, 0, syncFileRangeWrite)
	runtime.KeepAlive(f)
	switch err {
	case syscall.ENOSYS, syscall.EOPNOTSUPP, syscall.EINVAL, syscall.EPERM:
		return nil
	}
	return err
}
