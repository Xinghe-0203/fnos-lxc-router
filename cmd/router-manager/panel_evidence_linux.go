package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"fnos-router/internal/offlinediag"
)

// No configurable path, background collector, daemon socket, web input, or
// direct access to the helper's journal. The local administrator controls
// both fixed names below /run. The package can read, never publish, either.
const (
	pinFile    = "fnos-router-panel.pin"
	sampleFile = "fnos-router-panel.sample"
)

func noPanelEvidence(reason string) guestObservation {
	return guestObservation{Source: "none", State: "unknown", Reason: reason}
}

func readPanelObservation() guestObservation {
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		return noPanelEvidence("untrusted")
	}
	return (panelReader{run: "/run", owner: 0, group: uint32(os.Getegid())}).observe(time.Now)
}

// Tests use a private substitute for the root-owned /run directory.
type panelReader struct {
	run          string
	owner, group uint32
}
type panelFile struct {
	bytes []byte
	stat  syscall.Stat_t
}

func (r panelReader) read(dir int, name string, limit int64) (panelFile, error) {
	// Reject a non-regular entry before opening it. The fixed parent is
	// root-controlled; still require that openat returns this same inode.
	var named syscall.Stat_t
	if err := syscall.Lstat(filepath.Join(r.run, name), &named); err != nil {
		return panelFile{}, err
	}
	if named.Mode != syscall.S_IFREG|0640 || named.Uid != r.owner || named.Gid != r.group ||
		named.Nlink != 1 || named.Size < 1 || named.Size > limit {
		return panelFile{}, offlinediag.ErrInvalid
	}
	fd, err := syscall.Openat(dir, name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return panelFile{}, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var before, after syscall.Stat_t
	if syscall.Fstat(fd, &before) != nil || !samePanelFile(named, before) {
		return panelFile{}, offlinediag.ErrInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) != before.Size || syscall.Fstat(fd, &after) != nil || !samePanelFile(before, after) {
		return panelFile{}, offlinediag.ErrInvalid
	}
	return panelFile{bytes: b, stat: after}, nil
}

func samePanelFile(a, b syscall.Stat_t) bool {
	// atime may advance during this read. Compare the inode and change time.
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Ctim == b.Ctim && a.Mtim == b.Mtim && a.Size == b.Size &&
		a.Nlink == b.Nlink && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid
}

func (r panelReader) observe(now func() time.Time) guestObservation {
	bad := noPanelEvidence("untrusted")
	dir, err := syscall.Open(r.run, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return bad
	}
	defer syscall.Close(dir)
	var base syscall.Stat_t
	if syscall.Fstat(dir, &base) != nil || base.Uid != r.owner || base.Mode&0022 != 0 {
		return bad
	}
	pin, err := r.read(dir, pinFile, 65)
	if errors.Is(err, os.ErrNotExist) {
		return noPanelEvidence("not-configured")
	}
	if err != nil {
		return bad
	}
	sample, err := r.read(dir, sampleFile, offlinediag.PanelMaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return noPanelEvidence("no-sample")
	}
	if err != nil {
		return bad
	}
	// Each file must still be the same generation; atomic replacement while
	// reading either file invalidates this observation. No retries or cache.
	var end syscall.Stat_t
	if syscall.Lstat(filepath.Join(r.run, pinFile), &end) != nil || !samePanelFile(pin.stat, end) ||
		syscall.Lstat(filepath.Join(r.run, sampleFile), &end) != nil || !samePanelFile(sample.stat, end) ||
		syscall.Lstat(r.run, &end) != nil || end.Dev != base.Dev || end.Ino != base.Ino || end.Uid != r.owner || end.Mode&0022 != 0 {
		return bad
	}
	checked := now()
	s, err := offlinediag.ParsePanel(pin.bytes, sample.bytes, checked)
	// A target first provisioned or changed with/after this sample is not
	// an independent commitment. ctime cannot be preserved by copying.
	if err != nil || pin.stat.Ctim.Nano()/int64(time.Millisecond) >= s.ObservedAtMS {
		return noPanelEvidence("invalid-or-expired")
	}
	return guestObservation{Source: "operator-snapshot", State: s.Incus.State, Reason: "observed",
		ObservedAtMS: s.ObservedAtMS, CheckedAtMS: checked.UnixMilli()}
}
