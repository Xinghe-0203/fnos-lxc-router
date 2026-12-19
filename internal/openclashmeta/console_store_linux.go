package openclashmeta

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"fnos-router/internal/lxclocal"
)

// Separate host-admin storage. Never take an installation path, ownership
// information or a journal from a managed guest, the FPK or its web user.
const consoleDir24 = "fnos-router-lxc-opkg24"

type adminRoot24 struct {
	anchor string
	owner  lxclocal.Mapping
}

type fileStamp24 struct {
	dev, ino     uint64
	mtime, ctime syscall.Timespec
}

func stamp24(st os.FileInfo) fileStamp24 {
	s := st.Sys().(*syscall.Stat_t)
	return fileStamp24{uint64(s.Dev), s.Ino, s.Mtim, s.Ctim}
}

func (a adminRoot24) open(leaf string) (*os.File, error) {
	if leaf != "journal" && leaf != "media" {
		return nil, ErrDeclined
	}
	const flags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	d, e := os.OpenFile(a.anchor, flags, 0)
	if e != nil {
		return nil, ErrDeclined
	}
	for i, name := range []string{"var", "lib", consoleDir24, leaf, ""} {
		st, e := d.Stat()
		if e != nil || !st.IsDir() || st.Mode()&^(os.ModeDir|0755) != 0 ||
			st.Sys().(*syscall.Stat_t).Uid != a.owner.UIDBase || st.Sys().(*syscall.Stat_t).Gid != a.owner.GIDBase ||
			(i >= 3 && st.Mode() != os.ModeDir|0700) {
			d.Close()
			return nil, ErrDeclined
		}
		if name == "" {
			return d, nil
		}
		fd, e := syscall.Openat(int(d.Fd()), name, flags, 0)
		d.Close()
		if e != nil {
			return nil, ErrDeclined
		}
		d = os.NewFile(uintptr(fd), "admin-directory")
	}
	return nil, ErrDeclined
}

func (a adminRoot24) same(leaf string, pinned *os.File) bool {
	d, e := a.open(leaf)
	if e != nil {
		return false
	}
	defer d.Close()
	here, e := d.Stat()
	old, other := pinned.Stat()
	return e == nil && other == nil && os.SameFile(here, old)
}

// Pin through O_PATH before taking any readable descriptor, and compare
// both timestamps and the actual directory entry again after the read.
func (d guestDisk24) text24(ctx context.Context, name string, mode os.FileMode, limit int64) (string, fileStamp24, error) {
	none := fileStamp24{}
	if ctx.Err() != nil {
		return "", none, ErrDeclined
	}
	f, e := d.open(name, mode)
	if e != nil {
		return "", none, ErrDeclined
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || st.Size() < 1 || st.Size() > limit {
		return "", none, ErrDeclined
	}
	raw, e := io.ReadAll(cancellable{ctx, io.LimitReader(f, st.Size()+1)})
	if e != nil || int64(len(raw)) != st.Size() || ctx.Err() != nil {
		return "", none, ErrDeclined
	}
	again, e := d.open(name, mode)
	if e != nil {
		return "", none, ErrDeclined
	}
	defer again.Close()
	live, e := again.Stat()
	if e != nil || stamp24(live) != stamp24(st) {
		return "", none, ErrDeclined
	}
	return string(raw), stamp24(st), nil
}

// The enrollment certificate here is local intent, not a substitute for
// source, build, feed or terminal approval. Revocation by removal/replacement
// is observed even if byte-identical content is subsequently reinstated.
type permit24 struct {
	instance [16]byte
	owner    [32]byte
	revision uint64
	recipe   string
	set      [32]byte
}

func (p permit24) wire() string {
	return fmt.Sprintf("fnos-router/opkg24-permit/v1\n%x\n%x\n%d\n%s\n%x\n", p.instance, p.owner, p.revision, p.recipe, p.set)
}

func parsePermit24(raw string, set [32]byte) (permit24, error) {
	lines := strings.Split(raw, "\n")
	if len(lines) != 7 || len(lines[1]) != 32 || !validDigest(lines[2]) || !validDigest(lines[4]) || set == [32]byte{} {
		return permit24{}, ErrDeclined
	}
	p := permit24{recipe: lines[4], set: set}
	_, e1 := hex.Decode(p.instance[:], []byte(lines[1]))
	_, e2 := hex.Decode(p.owner[:], []byte(lines[2]))
	n, e3 := strconv.ParseUint(lines[3], 10, 64)
	p.revision = n
	if e1 != nil || e2 != nil || e3 != nil || p.instance == [16]byte{} || n == 0 || n == ^uint64(0) || p.wire() != raw {
		return permit24{}, ErrDeclined
	}
	return p, nil
}

func intent24(p Pending) string {
	return fmt.Sprintf("fnos-router/opkg24-intent/v1\n%x\n%x\n%x\n%x\n%x\n%s\n%d\n%x\n",
		p.Ticket, p.Guest.Instance, p.Guest.Owner, p.Guest.Session, p.Guest.Boot, p.Guest.RootSHA256, p.Revision, p.Set)
}

func receipt24(r Receipt) string {
	return "fnos-router/opkg24-receipt/v1\n" + intent24(r.Pending) + r.InstalledDBSHA256 + "\n" + r.CoreExecutableSHA256 + "\n"
}

// Intent and receipt form a write-once pair. A torn write, a conflicting
// install, a reboot or a lost acknowledgement MUST NOT authorize a retry.
// No truncate/rename/remove recovery path. The successful intent is history,
// not reusable authority, and only the exact complete receipt closes it.
type journal24 struct {
	loc    adminRoot24
	dir    *os.File
	name   string
	intent fileStamp24
}

func (a adminRoot24) lock(instance [16]byte) (*journal24, error) {
	if instance == [16]byte{} {
		return nil, ErrDeclined
	}
	d, e := a.open("journal")
	if e != nil {
		return nil, ErrDeclined
	}
	j := &journal24{loc: a, dir: d, name: hex.EncodeToString(instance[:])}
	if syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil || !a.same("journal", d) ||
		!j.disk().missing(j.name+".intent") || !j.disk().missing(j.name+".receipt") {
		j.close()
		return nil, ErrDeclined
	}
	return j, nil
}
func (j *journal24) close() {
	if j != nil && j.dir != nil {
		j.dir.Close()
		j.dir = nil
	}
}
func (j *journal24) disk() guestDisk24 { return guestDisk24{j.dir, j.loc.owner} }

func (j *journal24) append(ctx context.Context, suffix, want string) (fileStamp24, error) {
	none := fileStamp24{}
	if j == nil || j.dir == nil || (suffix != ".intent" && suffix != ".receipt") || ctx.Err() != nil || !j.loc.same("journal", j.dir) {
		return none, ErrUnconfirmed
	}
	name := j.name + suffix
	fd, e := syscall.Openat(int(j.dir.Fd()), name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return none, ErrUnconfirmed
	}
	f := os.NewFile(uintptr(fd), "installation-record")
	n, e := io.WriteString(f, want)
	ok := e == nil && n == len(want) && f.Sync() == nil
	original, statErr := f.Stat()
	if f.Close() != nil || !ok || statErr != nil || j.dir.Sync() != nil || ctx.Err() != nil {
		return none, ErrUnconfirmed
	}
	got, stamp, e := j.disk().text24(ctx, name, 0600, 2048)
	if e != nil || got != want || stamp != stamp24(original) || !j.loc.same("journal", j.dir) {
		return none, ErrUnconfirmed
	}
	return stamp, nil
}

func (j *journal24) verify(ctx context.Context, p Pending) bool {
	if j == nil || j.dir == nil || j.name != hex.EncodeToString(p.Guest.Instance[:]) || j.intent == (fileStamp24{}) ||
		!j.loc.same("journal", j.dir) || !j.disk().missing(j.name+".receipt") {
		return false
	}
	got, stamp, e := j.disk().text24(ctx, j.name+".intent", 0600, 2048)
	return e == nil && j.intent == stamp && got == intent24(p) && ctx.Err() == nil
}
