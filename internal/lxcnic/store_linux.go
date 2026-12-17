package lxcnic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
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
	dir      string
	owner    uint32
	transfer *vethOVSScope // only a separately authenticated operator round
}

type lockedDir struct {
	storage
	f            *os.File
	records      map[string]record
	hold         string
	inserted     bool
	insertDigest [32]byte // pinned by the writer or an independent copy of this attempt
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
	d, _, err := s.lockWithReport(nil)
	return d, err
}

// A valid activation hold yields only its fingerprint and ErrPending.
// No caller, including a diagnostic reader, gets a mutable handle to a
// directory under a hold. Private records never leave this package.
func (s storage) lockOrReport() (*lockedDir, [32]byte, error) {
	return s.lockWithReport(func(d *lockedDir) [32]byte {
		h, err := d.readActivation()
		if err != nil {
			return [32]byte{}
		}
		return h.Digest
	})
}

// Ordinary operations deny on the directory entry alone. Keep the diagnostic
// decoder and offline OVS transaction generator out of native start admission.
func (s storage) lockWithReport(report func(*lockedDir) [32]byte) (*lockedDir, [32]byte, error) {
	var none [32]byte
	// The authority check precedes the lock. An independent provider may
	// inspect the catalog and cannot be called under its exclusive lock.
	if s.transfer != nil && !s.transfer.admit() {
		return nil, none, ErrPending
	}
	d, err := s.lockDirectory()
	if err != nil {
		return nil, none, err
	}
	if err = d.scanCatalog(); err != nil {
		d.close()
		return nil, none, d.outcome(err)
	}
	if d.hold == activationPendingName {
		defer d.close()
		if report != nil {
			return nil, report(d), ErrPending
		}
		return nil, none, ErrPending
	}
	return d, none, nil
}

// Open and lock the same private directory without assuming a profile layout.
// The ownership ledger uses this primitive with its own exact single record.
func (s storage) lockDirectory() (*lockedDir, error) {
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
	if err := syscall.Flock(d.fd(), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		d.close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, ErrPrivate
	}
	if !d.pinned() {
		d.close()
		return nil, ErrPrivate
	}
	return d, nil
}

// Read the full bounded set under the existing exclusive lock. Never acquire
// or release the lock as part of a post-write rescan.
func (d *lockedDir) scanCatalog() error {
	names, err := d.f.Readdirnames(maxEntries + 4)
	if err != nil && !errors.Is(err, io.EOF) {
		return ErrPrivate
	}
	for _, name := range names {
		if name == ".pending" || name == ".publish" {
			return ErrPending
		}
	}
	birth := slices.Index(names, vethCreatePendingName)
	if birth >= 0 || d.transfer != nil {
		if birth < 0 || d.transfer == nil ||
			!d.transfer.matchesCatalog(d, slices.Contains(names, activationPendingName)) {
			return ErrPending
		}
		names = slices.Delete(names, birth, birth+1)
	}
	if i := slices.Index(names, activationPendingName); i >= 0 {
		d.hold = activationPendingName
		names = slices.Delete(names, i, i+1)
	}
	if i := slices.Index(names, activationInsertName); i >= 0 {
		// A receipt by itself never authorizes recovery or an ordinary start.
		if d.hold != activationPendingName {
			return ErrPending
		}
		d.inserted = true
		names = slices.Delete(names, i, i+1)
	}
	return d.scanProfiles(names)
}

// Only the caller can account for non-profile entries. In particular, the
// diagnostic reader checks the journals in their own closed, read-only scope.
func (d *lockedDir) scanProfiles(names []string) error {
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
	if d.transfer != nil && digest(d.records) != d.transfer.state.Seal.Records {
		return ErrPending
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

// Only the insert sidecar can carry a full base64-encoded, bounded
// OVSDB reply. All existing profile and pending limits stay unchanged.
func recordLimit(name string) int64 {
	if name == activationInsertName {
		return (maxActivationReply+2)/3*4 + maxRecord
	}
	return maxRecord
}

func (d *lockedDir) readJSON(name string, out any) error {
	return d.readPinnedJSON(name, out, switchFile{})
}

func (d *lockedDir) readPinnedJSON(name string, out any, pin switchFile) error {
	fd, err := syscall.Openat(d.fd(), name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ErrPrivate
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Mode() != 0600 || st.Size() <= 0 || st.Size() > recordLimit(name) ||
		(pin != (switchFile{}) && switchIdentity(st) != pin) {
		return ErrPrivate
	}
	raw := st.Sys().(*syscall.Stat_t)
	if raw.Uid != d.owner || raw.Nlink != 1 {
		return ErrPrivate
	}
	b, err := io.ReadAll(io.LimitReader(f, recordLimit(name)+1))
	if err != nil || int64(len(b)) != st.Size() || json.Unmarshal(b, out) != nil {
		return ErrPrivate
	}
	canonical, err := json.Marshal(out)
	if err != nil || !bytes.Equal(canonical, b) {
		return ErrPrivate
	}
	if pin != (switchFile{}) {
		opened, err := f.Stat()
		named, lookup := os.Lstat(filepath.Join(d.dir, name))
		if err != nil || lookup != nil || switchIdentity(opened) != pin || switchIdentity(named) != pin {
			return ErrPrivate
		}
	}
	return nil
}

func (d *lockedDir) decode(name string) (record, error) {
	var e envelope
	if d.readJSON(name, &e) != nil || e.Digest != digest(e.Record) ||
		(e.Record.Phase != Staged && e.Record.Phase != Withdrawn) || !e.Record.Profile.valid() {
		return record{}, ErrPrivate
	}
	return e.Record, nil
}

// Keep the newly created inode pinned until the independent readback is
// complete. Equal bytes in a replacement file do not prove it was synced.
func (d *lockedDir) createJSON(name string, v any, verify func() bool) (result error) {
	b, err := json.Marshal(v)
	if err != nil || int64(len(b)) > recordLimit(name) || !d.pinned() {
		return ErrPending
	}
	fd, err := syscall.Openat(d.fd(), name, syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_WRONLY|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return ErrPending
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() {
		if f.Close() != nil {
			result = ErrPending
		}
	}()
	n, err := f.Write(b)
	// Also attempt to persist the blocking directory entry on short writes
	// and sync errors. Success is impossible if either sync fails.
	fileErr := f.Sync()
	dirErr := d.f.Sync()
	if err != nil || n != len(b) || fileErr != nil || dirErr != nil {
		return ErrPending
	}
	before, err := f.Stat()
	if err != nil || !verify() || !d.pinned() {
		return ErrPending
	}
	after, err := os.Lstat(filepath.Join(d.dir, name))
	if err != nil || !os.SameFile(before, after) {
		return ErrPending
	}
	a, bstat := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
	if a.Ctim != bstat.Ctim || a.Mtim != bstat.Mtim {
		return ErrPending
	}
	return nil
}

func (d *lockedDir) put(name string, r record) error {
	return d.createJSON(name, envelope{r, digest(r)}, func() bool {
		got, err := d.decode(name)
		return err == nil && got == r
	})
}

// The first write is not a publication. A failed post-lease check or an
// interrupted write preserves a hold rather than claiming rollback or retry.
func (d *lockedDir) pending(r record) error {
	if d.hold != "" {
		return ErrPending
	}
	d.hold = ".pending"
	return d.put(d.hold, r)
}

func (d *lockedDir) outcome(err error) error {
	if d.hold != "" {
		return ErrPending
	}
	return err
}

func (d *lockedDir) commit(ctx context.Context, r record) (Receipt, error) {
	if d.hold != ".pending" || ctx.Err() != nil {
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

// DirectoryName is the fixed sibling of the native controller's private root.
const DirectoryName = "fnos-router-nic"

// WithDiskOnlyStart holds an existing NIC catalog across the native owner's
// synchronous disk-only operation. A staged profile never grants permission
// to attach. Only a negative check is exposed, never a handle or a receipt.
// The owner must pin the path and recheck at dispatch and before settlement.
func WithDiskOnlyStart(dir string, run func(stable func() bool) error) error {
	if run == nil || filepath.Base(dir) != DirectoryName {
		return ErrInvalid
	}
	d, err := (storage{dir: dir, owner: uint32(os.Geteuid())}).lock()
	if err != nil {
		return err
	}
	defer d.close()
	return run(func() bool { return d.pinned() && d.sameActivationCatalog() && d.pinned() })
}
