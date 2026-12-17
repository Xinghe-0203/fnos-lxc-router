package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	nativeRuntime       = "/run/fnos-lxc-ovs"
	nativeArchive       = "/var/lib/.fnos-lxc-ovs-archive"
	nativeWorkerImage   = "/usr/libexec/fnos-lxc/router-lxc-ovs-worker"
	nativeGrantName     = "launch.v1"
	nativeEvidenceLimit = 384 << 10
)

func nativeBoot() [32]byte {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(raw) != 37 || raw[36] != '\n' || !validOVSID(string(raw[:36])) {
		return [32]byte{}
	}
	return sha256.Sum256(raw)
}

// Permission checks cover every ancestor. A private directory's ctime
// changes as its socket entries are created; pin the directory object,
// and pin immutable regular entries separately, including their ctime.
func nativeDirectory(path string, private bool) vethNode {
	var none vethNode
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || os.Geteuid() != 0 {
		return none
	}
	var out vethNode
	for p := path; ; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 ||
			st.Sys().(*syscall.Stat_t).Uid != 0 {
			return none
		}
		if p == path {
			if private && st.Mode() != os.ModeDir|0700 {
				return none
			}
			f := switchIdentity(st)
			out = vethNode{f.Device, f.Inode}
		}
		if p == "/" {
			return out
		}
	}
}

func (p NativePermit) directories() bool {
	return p.Proposal.Rendezvous.valid() && p.Proposal.Archive.valid() &&
		nativeDirectory(nativeRuntime, true).valid() &&
		nativeDirectory(p.directory(), true) == p.Proposal.Rendezvous &&
		nativeDirectory(nativeArchive, true) == p.Proposal.Archive
}

func nativeRegular(st os.FileInfo, owner uint32, limit int) bool {
	if st == nil || st.Mode() != 0600 || st.Size() < 1 || st.Size() > int64(limit) {
		return false
	}
	raw := st.Sys().(*syscall.Stat_t)
	return raw.Uid == owner && raw.Nlink == 1
}

// The caller owns the directory lock. This is a private, bounded copy,
// not another record type accepted in the profile or supervisor catalogs.
func (d *lockedDir) nativeRead(name string, limit int) ([]byte, switchFile, error) {
	var none switchFile
	if filepath.Base(name) != name || !d.pinned() {
		return nil, none, ErrPrivate
	}
	fd, err := syscall.Openat(d.fd(), name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, none, ErrPrivate
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !nativeRegular(st, d.owner, limit) {
		return nil, none, ErrPrivate
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	after, check := f.Stat()
	current, e := os.Lstat(filepath.Join(d.dir, name))
	if err != nil || check != nil || e != nil || len(b) != int(st.Size()) ||
		!sameVethMarker(st, after) || !sameVethMarker(st, current) || !d.pinned() {
		return nil, none, ErrPrivate
	}
	return b, switchIdentity(st), nil
}

func (d *lockedDir) nativeWrite(ctx context.Context, name string, b []byte, limit int) error {
	if ctx == nil || ctx.Err() != nil || filepath.Base(name) != name || len(b) < 1 || len(b) > limit || !d.pinned() {
		return ErrPrivate
	}
	const flags = syscall.O_WRONLY | syscall.O_CREAT | syscall.O_EXCL | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	fd, err := syscall.Openat(d.fd(), name, flags, 0600)
	if err != nil {
		return ErrPending
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	n, err := f.Write(b)
	if err != nil || n != len(b) || f.Sync() != nil || d.f.Sync() != nil || ctx.Err() != nil {
		return ErrPending
	}
	st, err := f.Stat()
	got, pin, e := d.nativeRead(name, limit)
	if err != nil || e != nil || switchIdentity(st) != pin || !bytes.Equal(b, got) || ctx.Err() != nil {
		return ErrPending
	}
	return nil
}

func (g NativeGrant) publish(ctx context.Context) error {
	p := g.Permit
	if _, _, _, err := g.Verify(); err != nil || !p.directories() ||
		p.Authorities[labOwner].Cred.Pid != int32(os.Getpid()) {
		return ErrPrivate
	}
	d, err := (storage{dir: p.directory()}).lockDirectory()
	if err != nil {
		return err
	}
	defer d.close()
	raw, err := json.Marshal(g)
	if err != nil || !p.directories() || d.nativeWrite(ctx, nativeGrantName, raw, operatorFrameLimit) != nil ||
		!p.directories() {
		return ErrPending
	}
	return nil
}

// Workers look up authorization independently. Only the direct parent
// identity (for the controller) or self (for the supervisor) names the
// rendezvous. The startup byte/round digest is NOT a source of trust.
func readNativeGrant(supervisor int32) (NativeGrant, error) {
	var g NativeGrant
	if supervisor <= 1 || !nativeDirectory(nativeRuntime, true).valid() {
		return g, ErrPrivate
	}
	dir := nativeRuntime + "/" + strconv.Itoa(int(supervisor))
	d, err := (storage{dir: dir}).lockDirectory()
	if err != nil {
		return g, err
	}
	defer d.close()
	raw, _, err := d.nativeRead(nativeGrantName, operatorFrameLimit)
	if err != nil || !nativeCanonical(raw, &g) || g.Permit.Proposal.Supervisor.Cred.Pid != supervisor ||
		!g.Permit.directories() {
		return NativeGrant{}, ErrPrivate
	}
	if _, _, _, err = g.Verify(); err != nil {
		return NativeGrant{}, err
	}
	return g, nil
}

func nativeCanonical(raw []byte, dst any) bool {
	if len(raw) == 0 || len(raw) > operatorFrameLimit || json.Unmarshal(raw, dst) != nil {
		return false
	}
	canonical, err := json.Marshal(dst)
	return err == nil && bytes.Equal(canonical, raw)
}

func (p NativePermit) evidenceName() string {
	launch := p.Proposal.Assignment.Launch
	return hex.EncodeToString(launch[:]) + ".json"
}

func (p NativePermit) archive(ctx context.Context, r supervisorReadback) ([32]byte, error) {
	var none [32]byte
	o := p.Proposal.Assignment.Generation.Owner
	w := r.Bound.Watch
	if p.Proposal.Supervisor.Cred.Pid != int32(os.Getpid()) || !p.live() || !p.directories() ||
		r.Schema != captureSchema || w.Plan.Link != o.Target.Link || w.Plan.Epoch != o.Epoch ||
		w.Plan.Hold.Pending.Intent != o.Target.Intent || w.ID == none {
		return none, ErrPending
	}
	d, err := (storage{dir: nativeArchive}).lockDirectory()
	if err != nil {
		return none, ErrPending
	}
	defer d.close()
	raw, err := json.Marshal(r)
	if err != nil || !p.directories() || d.nativeWrite(ctx, p.evidenceName(), raw, nativeEvidenceLimit) != nil ||
		!p.directories() || !p.live() {
		return none, ErrPending
	}
	return sha256.Sum256(raw), nil
}

func (p NativePermit) archived(q labQuestion) bool {
	if q.Action != labRetained || q.Evidence == [32]byte{} || !p.directories() {
		return false
	}
	d, err := (storage{dir: nativeArchive}).lockDirectory()
	if err != nil {
		return false
	}
	defer d.close()
	raw, _, err := d.nativeRead(p.evidenceName(), nativeEvidenceLimit)
	var r supervisorReadback
	return err == nil && sha256.Sum256(raw) == q.Evidence && json.Unmarshal(raw, &r) == nil &&
		r.Schema == captureSchema && r.Bound.Watch == q.Watch && p.directories()
}

// Independently obtain the designated re-exec child, never use peer- or
// packet-supplied identity. The supervisor retains its CLONE_PIDFD
// handle. Require both actual anonymous pipes, matching executable,
// direct parent, stable birth and live credentials as well.
func nativeChild(parent CustodyPeer) (CustodyPeer, error) {
	var none CustodyPeer
	if !parent.Current() {
		return none, ErrPrivate
	}
	pid, ok := nativeChildID(parent.Cred.Pid)
	if !ok {
		return none, ErrPrivate
	}
	child, err := nativeActor(pid, parent.SHA256)
	if err != nil || !custodyChild(parent, child) || !nativePipes(parent.Cred.Pid, pid) ||
		!custodyChild(parent, child) {
		return none, ErrPrivate
	}
	return child, nil
}

func nativeEntries(path string, limit int) ([]string, bool) {
	d, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer d.Close()
	names, err := d.Readdirnames(limit + 1)
	return names, err == nil && len(names) > 0 && len(names) <= limit
}

func nativePIDInfo(raw string) int32 {
	if len(raw) > 4096 || !strings.HasSuffix(raw, "\n") {
		return 0
	}
	var pid, ns int32
	for line := range strings.SplitSeq(raw, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || key != "Pid" && key != "NSpid" {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) != 1 {
			return 0
		}
		id, err := strconv.ParseInt(fields[0], 10, 32)
		if err != nil || id <= 1 || strconv.FormatInt(id, 10) != fields[0] {
			return 0
		}
		if key == "Pid" {
			if pid != 0 {
				return 0
			}
			pid = int32(id)
		} else {
			if ns != 0 {
				return 0
			}
			ns = int32(id)
		}
	}
	if pid != ns {
		return 0
	}
	return pid
}

func nativeChildID(parent int32) (int32, bool) {
	if parent <= 1 {
		return 0, false
	}
	path := "/proc/" + strconv.Itoa(int(parent))
	names, ok := nativeEntries(path+"/fd", 512)
	if !ok {
		return 0, false
	}
	var pid int32
	// os.Process may independently duplicate the original pidfd for
	// Wait. All kernel records must designate the same live child.
	for _, name := range names {
		fd := path + "/fd/" + name
		target, err := os.Readlink(fd)
		if err != nil || target != "anon_inode:[pidfd]" {
			continue
		}
		b, e := os.ReadFile(path + "/fdinfo/" + name)
		id := nativePIDInfo(string(b))
		after, statErr := os.Readlink(fd)
		if e != nil || statErr != nil || after != target || id <= 1 || id == parent || pid != 0 && id != pid {
			return 0, false
		}
		pid = id
	}
	return pid, pid != 0
}

func nativePipes(parent, child int32) bool {
	pd := "/proc/" + strconv.Itoa(int(parent)) + "/fd"
	cd := "/proc/" + strconv.Itoa(int(child)) + "/fd/"
	names, ok := nativeEntries(pd, 512)
	if !ok {
		return false
	}
	var prev string
	for _, n := range []string{"3", "4"} {
		pipe, err := os.Readlink(cd + n)
		st, e := os.Stat(cd + n)
		if err != nil || e != nil || pipe == prev || !strings.HasPrefix(pipe, "pipe:[") ||
			st.Mode() != os.ModeNamedPipe|0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return false
		}
		matched := 0
		for _, name := range names {
			if v, err := os.Readlink(pd + "/" + name); err == nil && v == pipe {
				matched++
			}
		}
		if matched != 1 {
			return false
		}
		prev = pipe
	}
	return true
}
