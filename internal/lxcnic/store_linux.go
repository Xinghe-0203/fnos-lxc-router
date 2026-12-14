package lxcnic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	maxEntries = 256
	maxRecord  = 8192
)

type record struct {
	Phase   string
	Profile approvalTarget
}

func (r record) receipt() Receipt {
	return Receipt{r.Profile.Request.ID, r.Phase, r.Profile.Revision, digest(r)}
}

type envelope struct {
	Record record
	Digest [32]byte
}

type storage struct {
	dir   string
	owner uint32
}

type lockedDir struct {
	storage
	f       *os.File
	records map[string]record
	wrote   bool
}

func (d *lockedDir) close()  { d.f.Close() }
func (d *lockedDir) fd() int { return int(d.f.Fd()) }

func (d *lockedDir) pinned() bool {
	st, err := d.f.Stat()
	if err != nil || st.Mode() != os.ModeDir|0700 || st.Sys().(*syscall.Stat_t).Uid != d.owner {
		return false
	}
	check, err := os.Lstat(d.dir)
	return err == nil && os.SameFile(st, check)
}

// Lock the private directory, not an application-writable pid file.
// Every operation takes this lock before asking the native owner for its
// stopped lease. Neither lock is held during human confirmation.
func (s storage) lock() (*lockedDir, error) {
	if !filepath.IsAbs(s.dir) || s.dir == "/" || uint32(os.Geteuid()) != s.owner {
		return nil, ErrPrivate
	}
	path, err := filepath.EvalSymlinks(s.dir)
	if err != nil || path != s.dir {
		return nil, ErrPrivate
	}
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0022 != 0 || parent.Sys().(*syscall.Stat_t).Uid != s.owner {
		return nil, ErrPrivate
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrPrivate
	}
	d := &lockedDir{storage: s, f: f, records: map[string]record{}}
	if err = d.load(); err != nil {
		d.close()
		return nil, err
	}
	return d, nil
}

func (d *lockedDir) load() error {
	if err := syscall.Flock(d.fd(), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return ErrBusy
		}
		return ErrPrivate
	}
	if !d.pinned() {
		return ErrPrivate
	}
	names, err := d.f.Readdirnames(maxEntries + 2)
	if err != nil && !errors.Is(err, io.EOF) {
		return ErrPrivate
	}
	for _, name := range names {
		if name == ".pending" || name == ".publish" {
			return ErrPending
		}
	}
	if len(names) > maxEntries {
		return ErrPrivate
	}
	for _, name := range names {
		id, ok := strings.CutSuffix(name, ".json")
		if !ok || !validID(id) {
			return ErrPrivate
		}
		r, err := d.decode(name)
		if err != nil || r.Profile.Request.ID != id {
			return ErrPrivate
		}
		if r.Phase == Staged {
			if _, err := d.conflicts(r.Profile.Request); err != nil {
				return ErrPrivate
			}
		}
		d.records[id] = r
	}
	return nil
}

func (d *lockedDir) read(id string) (record, error) {
	r, ok := d.records[id]
	if !ok {
		return record{}, ErrChanged
	}
	return r, nil
}

func (d *lockedDir) conflicts(r Request) ([32]byte, error) {
	var prior [32]byte
	ip, _, _ := strings.Cut(r.Address, "/")
	for id, saved := range d.records {
		if saved.Phase == Withdrawn {
			if id == r.ID {
				prior = digest(saved)
			}
			continue
		}
		other := saved.Profile.Request
		existing, _, _ := strings.Cut(other.Address, "/")
		if id == r.ID || r.MAC == other.MAC || (ip != "" && ip == existing) {
			return [32]byte{}, ErrConflict
		}
	}
	if len(d.records) >= maxEntries && prior == ([32]byte{}) {
		return [32]byte{}, ErrPrivate
	}
	return prior, nil
}

func (d *lockedDir) decode(name string) (record, error) {
	fd, err := syscall.Openat(d.fd(), name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return record{}, ErrPrivate
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Mode() != 0600 || st.Size() <= 0 || st.Size() > maxRecord {
		return record{}, ErrPrivate
	}
	raw := st.Sys().(*syscall.Stat_t)
	if raw.Uid != d.owner || raw.Nlink != 1 {
		return record{}, ErrPrivate
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	var e envelope
	if err != nil || int64(len(b)) != st.Size() || json.Unmarshal(b, &e) != nil {
		return record{}, ErrPrivate
	}
	canonical, err := json.Marshal(e)
	if err != nil || !bytes.Equal(canonical, b) || e.Digest != digest(e.Record) ||
		(e.Record.Phase != Staged && e.Record.Phase != Withdrawn) || !e.Record.Profile.valid() {
		return record{}, ErrPrivate
	}
	return e.Record, nil
}

func (d *lockedDir) put(name string, r record) error {
	b, err := json.Marshal(envelope{r, digest(r)})
	if err != nil || len(b) > maxRecord || !d.pinned() {
		return ErrPending
	}
	fd, err := syscall.Openat(d.fd(), name, syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_WRONLY|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return ErrPending
	}
	f := os.NewFile(uintptr(fd), name)
	n, err := f.Write(b)
	if err == nil && n == len(b) {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil || n != len(b) || d.f.Sync() != nil {
		return ErrPending
	}
	if got, err := d.decode(name); err != nil || got != r {
		return ErrPending
	}
	return nil
}

// The first write is not a publication. A failed post-lease check or an
// interrupted write preserves a hold rather than claiming rollback or retry.
func (d *lockedDir) pending(r record) error {
	d.wrote = true
	return d.put(".pending", r)
}

func (d *lockedDir) outcome(err error) error {
	if d.wrote {
		return ErrPending
	}
	return err
}

func (d *lockedDir) commit(ctx context.Context, r record) (Receipt, error) {
	if !d.wrote || ctx.Err() != nil {
		return Receipt{}, ErrPending
	}
	pending, err := d.decode(".pending")
	if err != nil || pending != r || d.put(".publish", r) != nil {
		return Receipt{}, ErrPending
	}
	id := r.Profile.Request.ID
	name := id + ".json"
	if old, ok := d.records[id]; ok {
		if actual, err := d.decode(name); err != nil || old != actual {
			return Receipt{}, ErrPending
		}
	} else if _, err := os.Lstat(filepath.Join(d.dir, name)); !errors.Is(err, os.ErrNotExist) {
		return Receipt{}, ErrPending
	}
	if ctx.Err() != nil || !d.pinned() || syscall.Renameat(d.fd(), ".publish", d.fd(), name) != nil || d.f.Sync() != nil {
		return Receipt{}, ErrPending
	}
	if got, err := d.decode(name); err != nil || got != r || !d.pinned() || ctx.Err() != nil {
		return Receipt{}, ErrPending
	}
	if syscall.Unlinkat(d.fd(), ".pending") != nil || d.f.Sync() != nil {
		return Receipt{}, ErrPending
	}
	return r.receipt(), nil
}
