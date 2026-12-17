package lxcenroll

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

const (
	pinName     = "pin.json"
	pendingName = "pending.json"
	lastName    = "last.json"
	maxRecord   = 1024
)

type store struct {
	path     string
	uid, gid uint32
	trusted  func() bool
}

func trustedParents(base string) bool {
	for p := base; ; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode()&0022 != 0 {
			return false
		}
		if p == base && (st.Mode() != os.ModeDir|0700 || st.Sys().(*syscall.Stat_t).Gid != 0 || !plain(p)) {
			return false
		}
		if p == "/" {
			return true
		}
		if filepath.Dir(p) == p {
			return false
		}
	}
}

func plain(path string) bool {
	n, err := syscall.Listxattr(path, nil)
	return err == nil && n == 0
}

func (s store) private(path string, mode os.FileMode) (os.FileInfo, bool) {
	st, err := os.Lstat(path)
	if err != nil || st.Mode() != mode {
		return nil, false
	}
	raw := st.Sys().(*syscall.Stat_t)
	if raw.Uid != s.uid || raw.Gid != s.gid || !plain(path) ||
		(!st.IsDir() && (raw.Nlink != 1 || st.Size() < 1 || st.Size() > maxRecord)) {
		return nil, false
	}
	return st, true
}

type filePin struct {
	dev, ino uint64
	changed  syscall.Timespec
	text     string
}

type lease struct {
	store
	dir                *os.File
	pin, last, pending filePin
}

func (s store) acquire() (*lease, error) {
	if s.trusted == nil || !s.trusted() {
		return nil, ErrClosed
	}
	before, ok := s.private(s.path, os.ModeDir|0700)
	if !ok {
		return nil, ErrClosed
	}
	d, err := os.OpenFile(s.path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrClosed
	}
	l := &lease{store: s, dir: d}
	kept := false
	defer func() {
		if !kept {
			d.Close()
		}
	}()
	now, err := d.Stat()
	if err != nil || !os.SameFile(before, now) {
		return nil, ErrClosed
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, ErrClosed
	}
	if _, err := os.Lstat(l.at(pendingName)); !errors.Is(err, syscall.ENOENT) {
		return nil, ErrHeld
	}
	l.pin, ok = l.read(pinName, 0400)
	if !ok {
		return nil, ErrClosed
	}
	if _, err := os.Lstat(l.at(lastName)); !errors.Is(err, syscall.ENOENT) {
		l.last, ok = l.read(lastName, 0600)
		if !ok {
			return nil, ErrHeld
		}
	}
	if !l.intact() {
		return nil, ErrClosed
	}
	kept = true
	return l, nil
}

// All children are single-component constants resolved relative to the
// locked directory descriptor. Never follow the final component.
func (l *lease) at(leaf string) string {
	return "/proc/self/fd/" + strconv.FormatUint(uint64(l.dir.Fd()), 10) + "/" + leaf
}

func (l *lease) read(leaf string, mode os.FileMode) (filePin, bool) {
	path := l.at(leaf)
	st, ok := l.private(path, mode)
	if !ok {
		return filePin{}, false
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return filePin{}, false
	}
	defer f.Close()
	fd, err := f.Stat()
	if err != nil || !os.SameFile(st, fd) {
		return filePin{}, false
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	now, ok := l.private(path, mode)
	if err != nil || !ok || !os.SameFile(st, now) || int64(len(b)) != st.Size() || now.Size() != st.Size() {
		return filePin{}, false
	}
	r := st.Sys().(*syscall.Stat_t)
	if r.Ctim != now.Sys().(*syscall.Stat_t).Ctim {
		return filePin{}, false
	}
	return filePin{uint64(r.Dev), uint64(r.Ino), r.Ctim, string(b)}, true
}

func (l *lease) intact() bool {
	if !l.trusted() {
		return false
	}
	dir, ok := l.private(l.path, os.ModeDir|0700)
	fd, err := l.dir.Stat()
	if !ok || err != nil || !os.SameFile(dir, fd) {
		return false
	}
	expected := map[string]filePin{pinName: l.pin}
	if l.last.text != "" {
		expected[lastName] = l.last
	}
	if l.pending.text != "" {
		expected[pendingName] = l.pending
	}
	if _, err := l.dir.Seek(0, 0); err != nil {
		return false
	}
	names, err := l.dir.Readdirnames(len(expected) + 1)
	if err != nil && err != io.EOF || len(names) != len(expected) {
		return false
	}
	for _, name := range names {
		want, ok := expected[name]
		if !ok {
			return false
		}
		mode := os.FileMode(0600)
		if name == pinName {
			mode = 0400
		}
		if got, good := l.read(name, mode); !good || got != want || got.dev != uint64(dir.Sys().(*syscall.Stat_t).Dev) {
			return false
		}
		delete(expected, name)
	}
	return len(expected) == 0
}

// Before dispatch, persist a hold that no subsequent call can adopt, clear
// or execute. Even a partial/invalid pending file blocks the next caller.
func (l *lease) arm(r receipt) bool {
	if l.pending.text != "" || !l.intact() {
		return false
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > maxRecord {
		return false
	}
	f, err := os.OpenFile(l.at(pendingName), os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return false
	}
	n, writeErr := f.Write(raw)
	st, statErr := f.Stat()
	if errors.Join(writeErr, statErr, f.Sync(), f.Close()) != nil || n != len(raw) || l.dir.Sync() != nil {
		return false
	}
	got, ok := l.read(pendingName, 0600)
	node := st.Sys().(*syscall.Stat_t)
	if !ok || got.text != string(raw) || got.dev != uint64(node.Dev) || got.ino != uint64(node.Ino) ||
		got.changed != node.Ctim {
		return false
	}
	l.pending = got
	return l.intact()
}

// Publish only a verified transition, replacing the prior checkpoint of
// this same enrollment, never a caller-selected file or the native journal.
func (l *lease) finish() bool {
	if l.pending.text == "" || !l.intact() {
		return false
	}
	fd := int(l.dir.Fd())
	if syscall.Renameat(fd, pendingName, fd, lastName) != nil || l.dir.Sync() != nil {
		return false
	}
	got, ok := l.read(lastName, 0600)
	if !ok || got.text != l.pending.text || got.dev != l.pending.dev || got.ino != l.pending.ino {
		return false
	}
	l.last, l.pending = got, filePin{}
	return l.intact()
}
