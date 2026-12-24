package lxcroot

import (
	"os"
	"syscall"
	"time"
)

// The privileged controller holds LOCK_EX on this root-owned directory for
// the entire lifecycle transition. Operations and health probes share LOCK_SH.
// There is no lock file to unlink or reset after a crash.
const LifecycleDirectory = "/var/lib/fnos-router/service"

func BeginOperation(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
		f.Close()
		return nil, syscall.EPERM
	}
	if err := syscall.Flock(fd, syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Leave time for the result to traverse the socket after the worker stops.
// Queue time is part of the caller's budget and cannot extend a command.
const (
	ArchiveTimeout = 15 * time.Minute
	ReplyMargin    = 10 * time.Second
	ArchiveWait    = ArchiveTimeout + ReplyMargin
)
