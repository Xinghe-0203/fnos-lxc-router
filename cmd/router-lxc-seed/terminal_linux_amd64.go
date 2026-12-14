package main

import (
	"bytes"
	"context"
	"syscall"
	"time"
	"unsafe"
)

// Only the controlling terminal participates. Never fall back to stdin,
// stdout, an inherited answer descriptor, a file, or a command-line flag.
type tty struct {
	fd                               int
	foregroundGroup, session, device int32
}

func ioctl32(fd int, code uintptr) (int32, bool) {
	var n int32
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), code, uintptr(unsafe.Pointer(&n)))
	return n, e == 0
}

func openTTY() (*tty, error) {
	fd, e := syscall.Open("/dev/tty", syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOCTTY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, denied
	}
	group := syscall.Getpgrp()
	session, _, err := syscall.Syscall(syscall.SYS_GETSID, 0, 0, 0)
	device, ok := ioctl32(fd, syscall.TIOCGDEV)
	t := &tty{fd, int32(group), int32(session), device}
	var stat syscall.Stat_t
	if fd <= 2 || err != 0 || !ok || device == 0 || group <= 0 || session == 0 || syscall.Fstat(fd, &stat) != nil ||
		stat.Mode&syscall.S_IFMT != syscall.S_IFCHR || stat.Rdev != 0x500 || !t.foreground() {
		syscall.Close(fd)
		return nil, denied
	}
	return t, nil
}

func (t *tty) foreground() bool {
	for _, fd := range []int{t.fd, 0, 1, 2} {
		device, ok := ioctl32(fd, syscall.TIOCGDEV)
		if !ok || device != t.device {
			return false
		}
	}
	group, gok := ioctl32(t.fd, syscall.TIOCGPGRP)
	session, sok := ioctl32(t.fd, syscall.TIOCGSID)
	var mode syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(t.fd), syscall.TCGETS, uintptr(unsafe.Pointer(&mode)))
	return e == 0 && mode.Lflag&syscall.ICANON != 0 && mode.Lflag&syscall.ISIG != 0 &&
		gok && group == t.foregroundGroup && int(group) == syscall.Getpgrp() && sok && session == t.session
}

func (t *tty) empty() bool {
	n, ok := ioctl32(t.fd, syscall.TIOCINQ)
	return ok && n == 0 && t.foreground()
}

func wait(ctx context.Context) error {
	timer := time.NewTimer(30 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return denied
	case <-timer.C:
		return nil
	}
}

func (t *tty) display(ctx context.Context, s string) error {
	if len(s) == 0 || len(s) > 8192 {
		return denied
	}
	b := []byte(s)
	for len(b) != 0 {
		if ctx.Err() != nil || !t.foreground() {
			return denied
		}
		n, err := syscall.Write(t.fd, b)
		if err == syscall.EAGAIN || err == syscall.EINTR {
			if wait(ctx) != nil {
				return denied
			}
			continue
		}
		if err != nil || n <= 0 {
			return denied
		}
		b = b[n:]
	}
	return nil
}

func oneAnswer(b []byte) (string, error) {
	if len(b) < 2 || len(b) > 128 || b[len(b)-1] != '\n' || bytes.ContainsAny(b[:len(b)-1], "\x00\r\n") {
		return "", denied
	}
	return string(b[:len(b)-1]), nil
}

func (t *tty) answer(ctx context.Context) (string, error) {
	var line [129]byte
	for {
		if ctx.Err() != nil || !t.foreground() {
			return "", denied
		}
		n, e := syscall.Read(t.fd, line[:])
		if e == syscall.EAGAIN || e == syscall.EINTR {
			if wait(ctx) != nil {
				return "", denied
			}
			continue
		}
		if e != nil || n <= 0 || !t.empty() {
			return "", denied
		}
		return oneAnswer(line[:n])
	}
}
