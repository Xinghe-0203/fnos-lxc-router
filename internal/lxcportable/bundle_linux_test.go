package lxcportable

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const sampleID = "aa11bb22cc33dd44ee55ff6677889900"
const sampleData = "fake-rule: fixture-only\n"

var errBusy = errors.New("synthetic lease denied")

type stopped struct {
	root                                                          string
	busy, afterFailure, omit, duplicate, wrongOwner, liveRevision bool
}

func (s stopped) WithStoppedIdentity(ctx context.Context, id string, fn func(string, [32]byte, uint64) error) error {
	if s.busy || id != sampleID {
		return errBusy
	}
	if s.omit {
		return nil
	}
	identity := sha256.Sum256([]byte("fixture controller binding"))
	rev := uint64(2)
	if s.wrongOwner {
		identity = [32]byte{}
	}
	if s.liveRevision {
		rev = 3
	}
	if err := fn(s.root, identity, rev); err != nil {
		return err
	}
	if s.duplicate {
		_ = fn(s.root, identity, rev)
	}
	if s.afterFailure {
		return errBusy
	}
	return nil
}

type destination struct {
	t       *testing.T
	private string
	calls   int
	checked Mapping
	mode    string
}

func (d *destination) WithPreparedMapping(ctx context.Context, digest string, uidBase, gidBase uint32, populate func(string) error) error {
	d.calls++
	d.checked = Mapping{uidBase, gidBase}
	if d.mode == "reserved" {
		return errBusy
	}
	if d.mode == "omit" {
		return nil
	}
	final := filepath.Join(d.private, digest)
	if _, err := os.Lstat(final); !os.IsNotExist(err) {
		return errBusy
	}
	dir, err := os.MkdirTemp(d.private, ".test-only-")
	must(d.t, err)
	defer os.RemoveAll(dir)
	root := filepath.Join(dir, "rootfs")
	must(d.t, os.Mkdir(root, 0700))
	if d.mode == "preexisting" || d.mode == "ignore" {
		must(d.t, os.WriteFile(filepath.Join(root, "old"), []byte("not ours"), 0600))
	}
	if d.mode == "not-private" {
		must(d.t, os.Chmod(root, 0755))
	}
	if d.mode == "link" {
		must(d.t, os.Symlink("rootfs", filepath.Join(dir, "other")))
		root = filepath.Join(dir, "other")
	}
	if err := populate(root); err != nil {
		if d.mode == "ignore" {
			return nil
		}
		return err
	}
	if d.mode == "rollback" {
		return errBusy
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return os.Rename(dir, final)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type sample struct {
	src     stopped
	dst     *destination
	store   Store
	pub     ed25519.PublicKey
	key     ed25519.PrivateKey
	mapping Mapping
}

func fixture(t *testing.T) sample {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "instances", sampleID, "rootfs")
	for _, p := range []string{root, filepath.Join(base, "prepared"), filepath.Join(base, "scratch")} {
		must(t, os.MkdirAll(p, 0700))
		must(t, os.Chmod(p, 0700))
	}
	must(t, os.Chmod(root, 0755))
	for _, p := range []string{"bin", "dev", "etc", "etc/openclash", "etc/openclash/config", "proc", "sbin", "sys", "tmp", "usr", "usr/share"} {
		must(t, os.Mkdir(filepath.Join(root, p), 0755))
	}
	must(t, os.Chmod(filepath.Join(root, "tmp"), os.ModeSticky|0777))
	for k, v := range map[string]string{
		"bin/sh": "fixture executable, never run", "etc/openwrt_release": "DISTRIB_ID='iStoreOS'\n",
		"etc/openclash/config/test.yaml": sampleData, "etc/.selected": "fixture",
		"usr/share/" + strings.Repeat("a", 130): "long PAX path", "etc/openclash/空目录旁的文件": "",
	} {
		must(t, os.WriteFile(filepath.Join(root, k), []byte(v), 0600))
	}
	must(t, os.Chmod(filepath.Join(root, "bin/sh"), 0755))
	must(t, os.Symlink("../bin/sh", filepath.Join(root, "sbin/init")))
	must(t, os.Symlink("/tmp/run", filepath.Join(root, "run")))
	must(t, os.WriteFile(filepath.Join(filepath.Dir(root), "config"), []byte("sensitive-host-setting"), 0600))
	fixed := time.Unix(1700000000, 123456789)
	must(t, os.Chtimes(filepath.Join(root, "etc"), fixed, fixed))
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	return sample{src: stopped{root: root}, dst: &destination{t: t, private: filepath.Join(base, "prepared")}, store: Store{Dir: filepath.Join(base, "scratch")}, pub: pub, key: key, mapping: Mapping{uint32(os.Geteuid()), uint32(os.Getegid())}}
}

// An unprivileged test runner owns every fixture. Only the internal lower-level
// pipeline uses that one ID as base. No real chown, mount or daemon is needed.
func (x sample) local(m Mapping) error {
	if m != x.mapping {
		return ErrOwner
	}
	return nil
}
func (x sample) export(t *testing.T) (Manifest, []byte) {
	t.Helper()
	var b bytes.Buffer
	m, err := x.store.export(t.Context(), x.src, sampleID, x.key, &b, x.local, privateRoot)
	must(t, err)
	return m, b.Bytes()
}
func (x sample) restore(t *testing.T, approved Manifest, b []byte) error {
	t.Helper()
	return x.store.restore(t.Context(), bytes.NewReader(b), x.pub, approved, x.dst, x.mapping)
}
func noFiles(t *testing.T, p string) {
	t.Helper()
	names, err := os.ReadDir(p)
	must(t, err)
	if len(names) != 0 {
		t.Fatal("unexpected leftovers")
	}
}

func TestColdRootRoundTripAndReexport(t *testing.T) {
	x := fixture(t)
	m, b := x.export(t)
	if !m.valid(maxBytes) || m.Entries < 15 || bytes.Contains(b, []byte("sensitive-host-setting")) {
		t.Fatal("invalid inventory or host config leaked", m)
	}
	got, err := x.store.Verify(t.Context(), bytes.NewReader(b), x.pub)
	must(t, err)
	if got != m {
		t.Fatal("review differs")
	}
	must(t, x.restore(t, got, b))
	newRoot := filepath.Join(x.dst.private, m.SHA256, "rootfs")
	actual, err := os.ReadFile(filepath.Join(newRoot, "etc/openclash/config/test.yaml"))
	must(t, err)
	if string(actual) != sampleData {
		t.Fatal("guest bytes changed")
	}
	for _, p := range []string{".", "etc", "etc/openclash/config/test.yaml", "sbin/init", "run", "tmp", "bin/sh"} {
		old, err := os.Lstat(filepath.Join(x.src.root, p))
		must(t, err)
		now, err := os.Lstat(filepath.Join(newRoot, p))
		must(t, err)
		if os.SameFile(old, now) || old.Mode() != now.Mode() || !old.ModTime().Equal(now.ModTime()) {
			t.Fatal("metadata or inode mismatch", p)
		}
		if old.Mode()&os.ModeSymlink != 0 {
			a, err := os.Readlink(filepath.Join(x.src.root, p))
			must(t, err)
			b, err := os.Readlink(filepath.Join(newRoot, p))
			must(t, err)
			if a != b {
				t.Fatal("changed symlink")
			}
		}
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(newRoot), "config")); !os.IsNotExist(err) {
		t.Fatal("host config was copied")
	}
	if err := x.restore(t, got, b); !errors.Is(err, errBusy) {
		t.Fatal("duplicate target accepted")
	}
	// A second snapshot of the same tree has the same digest despite atime.
	again, wire := x.export(t)
	if again != m || !bytes.Equal(wire, b) {
		t.Fatal("not deterministic")
	}
	noFiles(t, x.store.Dir)
}

func TestSourceAndTargetPolicy(t *testing.T) {
	x := fixture(t)
	m, b := x.export(t)
	for _, src := range []stopped{{root: x.src.root, busy: true}, {root: x.src.root, omit: true}, {root: x.src.root, duplicate: true}, {root: x.src.root, liveRevision: true}, {root: x.src.root, wrongOwner: true}, {root: x.src.root, afterFailure: true}, {root: filepath.Dir(x.src.root)}} {
		var out bytes.Buffer
		if _, err := x.store.export(t.Context(), src, sampleID, x.key, &out, x.local, privateRoot); err == nil || out.Len() != 0 {
			t.Fatal("unsettled data published")
		}
	}
	if _, err := x.store.Export(t.Context(), x.src, sampleID, x.key, io.Discard); !errors.Is(err, ErrOwner) {
		t.Fatal("legacy private export layout accepted", err)
	}
	for _, mp := range []Mapping{{0, 0}, {1, 65536}, {65536, ^uint32(0) - 65535}, {^uint32(0), 65536}} {
		if err := x.store.Restore(t.Context(), bytes.NewReader(b), x.pub, m, x.dst, mp); !errors.Is(err, ErrOwner) {
			t.Fatal("unsafe remap", err)
		}
	}
	if !(Mapping{65536, ^uint32(0) - 65536}).valid() || x.dst.calls != 0 {
		t.Fatal("mapping check failed")
	}
	denied := Mapping{700000, 810000}
	x.dst.mode = "reserved"
	if err := x.store.Restore(t.Context(), bytes.NewReader(b), x.pub, m, x.dst, denied); !errors.Is(err, errBusy) || x.dst.checked != denied {
		t.Fatal("pre-provisioned mapping not checked", err)
	}
	noFiles(t, x.dst.private)
	for _, mode := range []string{"omit", "rollback", "preexisting", "not-private", "link", "ignore"} {
		x.dst.mode = mode
		if err := x.restore(t, m, b); err == nil {
			t.Fatal("unexpected success", mode)
		}
		noFiles(t, x.dst.private)
	}
	noFiles(t, x.store.Dir)
}

func TestSignatureDigestApprovalAndExactEOF(t *testing.T) {
	x := fixture(t)
	m, b := x.export(t)
	other, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	if _, err := x.store.Verify(t.Context(), bytes.NewReader(b), other); !errors.Is(err, ErrOwner) {
		t.Fatal("unknown signer", err)
	}
	for _, i := range []int{0, len(magic) + 2, len(magic) + 15, len(b) - int(m.TarBytes) - 1, len(b) - int(m.TarBytes)/2, len(b) - 1} {
		bad := bytes.Clone(b)
		bad[i] ^= 1
		if err := x.restore(t, m, bad); err == nil {
			t.Fatal("changed archive accepted", i)
		}
	}
	for _, bad := range [][]byte{nil, b[:len(magic)+3], b[:len(b)-1], append(bytes.Clone(b), 0)} {
		if err := x.restore(t, m, bad); err == nil {
			t.Fatal("invalid length")
		}
	}
	changed := m
	changed.SourceID = strings.Repeat("b", 32)
	if err = x.restore(t, changed, b); !errors.Is(err, ErrOwner) {
		t.Fatal("different source accepted")
	}
	changed = m
	changed.SourceBinding = strings.Repeat("c", 64)
	if err = x.restore(t, changed, b); !errors.Is(err, ErrOwner) {
		t.Fatal("different identity authorized")
	}
	changed = m
	changed.Revision += 2
	if err = x.restore(t, changed, b); !errors.Is(err, ErrOwner) {
		t.Fatal("different generation authorized")
	}
	changed = m
	changed.SHA256 = strings.Repeat("c", 64)
	if err = x.restore(t, changed, b); !errors.Is(err, ErrOwner) {
		t.Fatal("different content accepted")
	}
	if x.dst.calls != 0 {
		t.Fatal("unverified upload reached receiver")
	}
	noFiles(t, x.store.Dir)
}

func TestRejectActiveOrLossySource(t *testing.T) {
	for _, name := range []string{"host-hard-link", "fifo", "xattr", "runtime-content", "escape", "no-release", "unusable-init", "bad-mode", "guest-root-link"} {
		t.Run(name, func(t *testing.T) {
			x := fixture(t)
			root := x.src.root
			switch name {
			case "host-hard-link":
				must(t, os.Link(filepath.Join(filepath.Dir(root), "config"), filepath.Join(root, "etc/host-link")))
			case "fifo":
				must(t, syscall.Mkfifo(filepath.Join(root, "etc/fifo"), 0600))
			case "xattr":
				err := syscall.Setxattr(filepath.Join(root, "bin/sh"), "user.fixture", []byte("x"), 0)
				if err == syscall.ENOTSUP || err == syscall.EPERM {
					t.Skip("test filesystem has no user xattr support")
				}
				must(t, err)
			case "runtime-content":
				must(t, os.WriteFile(filepath.Join(root, "proc/one"), []byte("no"), 0600))
			case "escape":
				must(t, os.Symlink("../../etc/passwd", filepath.Join(root, "etc/escape")))
			case "no-release":
				must(t, os.Remove(filepath.Join(root, "etc/openwrt_release")))
			case "unusable-init":
				must(t, os.Chmod(filepath.Join(root, "bin/sh"), 0600))
			case "bad-mode":
				must(t, os.Chmod(root, 0777))
			case "guest-root-link":
				must(t, os.Rename(root, root+".real"))
				must(t, os.Symlink(root+".real", root))
			}
			var b bytes.Buffer
			if _, err := x.store.export(t.Context(), x.src, sampleID, x.key, &b, x.local, privateRoot); err == nil || b.Len() != 0 {
				t.Fatal("lossy/unsafe source accepted")
			}
			noFiles(t, x.store.Dir)
		})
	}
}

func TestBoundedCanceledAndNoBindMountAssumption(t *testing.T) {
	x := fixture(t)
	m, b := x.export(t)
	x.store.MaxTarBytes = m.TarBytes - 1
	if _, err := x.store.Verify(t.Context(), bytes.NewReader(b), x.pub); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	if _, err := x.store.export(t.Context(), x.src, sampleID, x.key, io.Discard, x.local, privateRoot); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := x.store.Verify(ctx, bytes.NewReader(b), x.pub); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	f, mount, err := diskRoot(x.src.root, privateRoot)
	must(t, err)
	defer f.Close()
	st, err := f.Stat()
	must(t, err)
	// Simulate a changed mount ID on the same device without mounting anything.
	walker := scanner{ctx: t.Context(), mount: mount + 1, device: uint64(st.Sys().(*syscall.Stat_t).Dev), mapping: x.mapping, writer: tar.NewWriter(io.Discard)}
	if err = walker.visit(f, x.src.root, ".", st, ""); !errors.Is(err, ErrTree) {
		t.Fatal("different mount accepted", err)
	}
	noFiles(t, x.store.Dir)
}

func signed(t *testing.T, key ed25519.PrivateKey, m Manifest, raw []byte, extra string) []byte {
	t.Helper()
	h := sha256.Sum256(raw)
	m.SHA256 = hex.EncodeToString(h[:])
	m.TarBytes = int64(len(raw))
	data, err := json.Marshal(m)
	must(t, err)
	if extra != "" {
		data = append(data[:len(data)-1], []byte(extra+"}")...)
	}
	head := binary.BigEndian.AppendUint32([]byte(magic), uint32(len(data)))
	head = append(head, data...)
	return append(append(head, ed25519.Sign(key, head)...), raw...)
}

func TestSignedButNoncanonicalArchive(t *testing.T) {
	x := fixture(t)
	m, b := x.export(t)
	raw := b[len(b)-int(m.TarBytes):]
	for _, bad := range [][]byte{
		signed(t, x.key, m, raw, `,"sourceId":"`+m.SourceID+`"`),
		signed(t, x.key, m, raw, `,"foreign":0`),
		signed(t, x.key, m, raw[:len(raw)-512], ""),
		signed(t, x.key, m, append(bytes.Clone(raw), make([]byte, 512)...), ""),
	} {
		if _, err := x.store.Verify(t.Context(), bytes.NewReader(bad), x.pub); err == nil {
			t.Fatal("noncanonical signed data accepted")
		}
	}
	for _, mutate := range []func(*Manifest){
		func(m *Manifest) { m.Revision++ },
		func(m *Manifest) { m.SourceBinding = strings.Repeat("0", 64) },
		func(m *Manifest) {
			if m.Arch == "amd64" {
				m.Arch = "arm64"
			} else {
				m.Arch = "amd64"
			}
		},
		func(m *Manifest) { m.DataBytes++ },
		func(m *Manifest) { m.Entries-- },
	} {
		bad := m
		mutate(&bad)
		if _, err := x.store.Verify(t.Context(), bytes.NewReader(signed(t, x.key, bad, raw, "")), x.pub); err == nil {
			t.Fatal("invalid signed manifest accepted")
		}
	}
	for _, mutate := range []func(*tar.Header){
		func(h *tar.Header) { h.Name = "../etc/openwrt_release" },
		func(h *tar.Header) { h.Name = "/etc/openwrt_release" },
		func(h *tar.Header) { h.Name = "etc/openclash/../openwrt_release" },
		func(h *tar.Header) { h.Uid = 65536 },
		func(h *tar.Header) { h.Mode = 04755 },
		func(h *tar.Header) { h.PAXRecords = map[string]string{"SCHILY.xattr.user.fake": "unsafe"} },
	} {
		var buf bytes.Buffer
		wr := tar.NewWriter(&buf)
		tr := tar.NewReader(bytes.NewReader(raw))
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			must(t, err)
			if h.Name == "etc/openwrt_release" {
				mutate(h)
			}
			must(t, wr.WriteHeader(h))
			_, err = io.Copy(wr, tr)
			must(t, err)
		}
		must(t, wr.Close())
		if _, err := x.store.Verify(t.Context(), bytes.NewReader(signed(t, x.key, m, buf.Bytes(), "")), x.pub); err == nil {
			t.Fatal("invalid signed entry accepted")
		}
	}
	noFiles(t, x.store.Dir)
}

// Exercise the exact production metadata policy without changing host owners
// or creating anything in /var/lib.
type dirInfo struct {
	os.FileInfo
	uid, gid uint32
	mode     os.FileMode
}

func (d dirInfo) Mode() os.FileMode { return d.mode }
func (d dirInfo) IsDir() bool       { return d.mode.IsDir() }
func (d dirInfo) Sys() any          { return &syscall.Stat_t{Uid: d.uid, Gid: d.gid} }

func TestDedicatedShiftedLayoutExportOnly(t *testing.T) {
	outer := dirInfo{mode: os.ModeDir | 0755}
	parent := dirInfo{gid: 812345, mode: os.ModeDir | 0710}
	tree := dirInfo{uid: 700000, gid: 812345, mode: os.ModeDir | 0755}
	root := "/var/lib/fnos-router-lxc-guest-812345/" + sampleID
	policy := shiftedRoot(sampleID)
	if !policy(root, outer, parent, tree) || privateRoot(root, outer, parent, tree) {
		t.Fatal("wrong export/staging policy")
	}
	for _, p := range []string{
		"/var/lib/fnos-router-lxc/instances/" + sampleID + "/rootfs",
		"/var/lib/fnos-router-lxc-guest-0812345/" + sampleID,
		"/var/lib/fnos-router-lxc-guest-812345/" + strings.Repeat("b", 32),
		"/tmp/fnos-router-lxc-guest-812345/" + sampleID, root + "/rootfs",
	} {
		if policy(p, outer, parent, tree) {
			t.Fatal("noncanonical layout accepted")
		}
	}
	for _, m := range []os.FileMode{0700, 0711, 0750, 0770, os.ModeSetgid | 0710} {
		p := parent
		p.mode = os.ModeDir | m
		if policy(root, outer, p, tree) {
			t.Fatal("shared or private parent accepted", m)
		}
	}
	for _, mutate := range []func(o, p, tr *dirInfo){
		func(o, p, tr *dirInfo) { o.mode |= 0020 },
		func(o, p, tr *dirInfo) { o.mode |= 0002 },
		func(o, p, tr *dirInfo) { o.uid = 1 },
		func(o, p, tr *dirInfo) { p.uid = 1 },
		func(o, p, tr *dirInfo) { p.gid++ },
		func(o, p, tr *dirInfo) { tr.uid = 0 },
		func(o, p, tr *dirInfo) { tr.mode = 0600 },
	} {
		o, p, tr := outer, parent, tree
		mutate(&o, &p, &tr)
		if policy(root, o, p, tr) {
			t.Fatal("untrusted ownership accepted")
		}
	}
	for _, gid := range []uint32{0, 65535, ^uint32(0) - 65535, ^uint32(0)} {
		p, tr := parent, tree
		p.gid = gid
		tr.gid = gid
		if policy("/var/lib/fnos-router-lxc-guest-"+strconv.FormatUint(uint64(gid), 10)+"/"+sampleID, outer, p, tr) {
			t.Fatal("invalid guest group")
		}
	}
}

type shortWriter struct{}

func (shortWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }

type stalledReader struct{}

func (stalledReader) Read(b []byte) (int, error) { return 0, nil }

func TestSpoolBoundariesShortWriteAndStalledRead(t *testing.T) {
	x := fixture(t)
	if _, err := x.store.export(t.Context(), x.src, sampleID, x.key, shortWriter{}, x.local, privateRoot); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("short write", err)
	}
	if _, err := x.store.Verify(t.Context(), stalledReader{}, x.pub); !errors.Is(err, ErrBundle) {
		t.Fatal("stalled input", err)
	}
	link := filepath.Join(t.TempDir(), "alias")
	must(t, os.Symlink(filepath.Dir(x.store.Dir), link))
	for _, bad := range []string{"/", ".", filepath.Join(link, "scratch"), x.store.Dir + "/.", x.src.root} {
		s := Store{Dir: bad}
		if f, err := s.spool(); err == nil {
			f.Close()
			t.Fatal("nonprivate or noncanonical spool accepted")
		}
	}
	f, err := x.store.spool()
	must(t, err)
	defer f.Close()
	st, err := f.Stat()
	must(t, err)
	if st.Mode()&0077 != 0 || st.Sys().(*syscall.Stat_t).Nlink != 0 {
		t.Fatal("scratch file has a visible name or permissions")
	}
	noFiles(t, x.store.Dir)
}

func TestRedundantCheckRollsBackMidstreamCorruption(t *testing.T) {
	x := fixture(t)
	m, b := x.export(t)
	_, f, err := x.store.receive(t.Context(), bytes.NewReader(b), x.pub)
	must(t, err)
	defer f.Close()
	// Simulate a spool fault after receipt, before final verification. No
	// staged byte may be promoted, even if it has already reached disk.
	off := bytes.Index(b[len(b)-int(m.TarBytes):], []byte(sampleData))
	if off < 0 {
		t.Fatal("fixture missing")
	}
	_, err = f.WriteAt([]byte{'!'}, int64(off))
	must(t, err)
	err = x.dst.WithPreparedMapping(t.Context(), m.SHA256, x.mapping.UIDBase, x.mapping.GIDBase, func(root string) error {
		corruption := populate(t.Context(), root, f, m, x.mapping)
		if !errors.Is(corruption, ErrBundle) {
			t.Fatal("missed revalidation", corruption)
		}
		if _, err := os.Lstat(filepath.Join(root, "etc/openclash/config/test.yaml")); err != nil {
			t.Fatal("not a mid-stream test")
		}
		return corruption
	})
	if !errors.Is(err, ErrBundle) {
		t.Fatal("unexpected stage status", err)
	}
	noFiles(t, x.dst.private)
	noFiles(t, x.store.Dir)
}

func TestAbsoluteLinksNeverTouchHostTarget(t *testing.T) {
	x := fixture(t)
	secret := []byte("fixture-not-part-of-guest")
	outside := filepath.Join(t.TempDir(), "host-test")
	must(t, os.WriteFile(outside, secret, 0600))
	old, err := os.Lstat(outside)
	must(t, err)
	must(t, os.Symlink(outside, filepath.Join(x.src.root, "etc/outside")))
	m, b := x.export(t)
	if bytes.Contains(b, secret) {
		t.Fatal("guest symlink followed during export")
	}
	must(t, x.restore(t, m, b))
	link, err := os.Readlink(filepath.Join(x.dst.private, m.SHA256, "rootfs/etc/outside"))
	must(t, err)
	now, err := os.Lstat(outside)
	must(t, err)
	if link != outside || !unchanged(old, now) {
		t.Fatal("host target opened or changed")
	}
}

func TestInventoryBoundsAndGraph(t *testing.T) {
	ts := time.Unix(1650000000, 999999999)
	initial := func() inventory {
		var v inventory
		must(t, v.observe(entry(".", tar.TypeDir, 0, 0755, 0, 0, ts, "")))
		return v
	}
	for _, h := range []*tar.Header{
		entry("zero", tar.TypeReg, -1, 0600, 0, 0, ts, ""),
		entry("large", tar.TypeReg, maxFile+1, 0600, 0, 0, ts, ""),
		entry("dev", tar.TypeReg, 1, 0600, 0, 0, ts, ""),
		entry("sys", tar.TypeSymlink, 0, 0777, 0, 0, ts, "/etc"),
		entry("hard", tar.TypeLink, 0, 0600, 0, 0, ts, "etc/passwd"),
		entry("device", tar.TypeChar, 0, 0600, 0, 0, ts, ""),
		entry("bad\nname", tar.TypeReg, 0, 0600, 0, 0, ts, ""),
		entry("inactive", tar.TypeSymlink, 0, 0777, 0, 0, ts, "etc/../other"),
		entry("missing/parent", tar.TypeDir, 0, 0700, 0, 0, ts, ""),
		entry(strings.Repeat("s", 256), tar.TypeDir, 0, 0700, 0, 0, ts, ""),
		entry(strings.Repeat("x/", 64)+"x", tar.TypeDir, 0, 0700, 0, 0, ts, ""),
	} {
		v := initial()
		if err := v.observe(h); err == nil {
			t.Fatalf("accepted invalid record: %q", h.Name)
		}
	}
	v := initial()
	v.bytes = maxData
	if err := v.observe(entry("a", tar.TypeReg, 1, 0644, 0, 0, ts, "")); !errors.Is(err, ErrLimit) {
		t.Fatal("total payload limit")
	}
	v = initial()
	v.names = maxNames
	if err := v.observe(entry("a", tar.TypeReg, 1, 0644, 0, 0, ts, "")); !errors.Is(err, ErrLimit) {
		t.Fatal("name budget")
	}
	v = initial()
	must(t, v.observe(entry("a", tar.TypeSymlink, 0, 0777, 0, 0, ts, "/etc")))
	if err := v.observe(entry("a/another", tar.TypeReg, 1, 0644, 0, 0, ts, "")); err == nil {
		t.Fatal("link used as parent")
	}
	v = initial()
	must(t, v.observe(entry("bin", tar.TypeDir, 0, 0755, 0, 0, ts, "")))
	must(t, v.observe(entry("bin/sh", tar.TypeSymlink, 0, 0777, 0, 0, ts, "/sbin/init")))
	must(t, v.observe(entry("etc", tar.TypeDir, 0, 0755, 0, 0, ts, "")))
	must(t, v.observe(entry("etc/openwrt_release", tar.TypeReg, 1, 0644, 0, 0, ts, "")))
	must(t, v.observe(entry("sbin", tar.TypeDir, 0, 0755, 0, 0, ts, "")))
	must(t, v.observe(entry("sbin/init", tar.TypeSymlink, 0, 0777, 0, 0, ts, "/bin/sh")))
	if err := v.complete(t.Context()); err == nil {
		t.Fatal("looped init graph accepted")
	}
}

func TestMultiBatchStreamingRestore(t *testing.T) {
	if testing.Short() {
		t.Skip("separate multi-batch disk test")
	}
	x := fixture(t)
	// Cross the 128-entry directory scan boundary and the 32 KiB metadata
	// budget multiple times with data. File contents are not kept in memory
	// by the transport; use a file as the wire for this test too.
	dir := filepath.Join(x.src.root, "etc/openclash/config")
	const n = 150
	for i := 0; i < n; i++ {
		must(t, os.WriteFile(filepath.Join(dir, "fixture-"+strconv.Itoa(i)), []byte(strconv.Itoa(i)), 0600))
	}
	data := bytes.Repeat([]byte{7, 0, 31, 22, 18}, 1<<20)
	must(t, os.WriteFile(filepath.Join(dir, "rules.db"), data, 0600))
	wire, err := os.CreateTemp(t.TempDir(), "wire-")
	must(t, err)
	defer wire.Close()
	m, err := x.store.export(t.Context(), x.src, sampleID, x.key, wire, x.local, privateRoot)
	must(t, err)
	if m.DataBytes < int64(len(data)) || m.Entries < n {
		t.Fatal("incomplete scan")
	}
	_, err = wire.Seek(0, io.SeekStart)
	must(t, err)
	got, err := x.store.Verify(t.Context(), wire, x.pub)
	must(t, err)
	if m != got {
		t.Fatal("review differs")
	}
	_, err = wire.Seek(0, io.SeekStart)
	must(t, err)
	must(t, x.store.restore(t.Context(), wire, x.pub, got, x.dst, x.mapping))
	restored := filepath.Join(x.dst.private, m.SHA256, "rootfs/etc/openclash/config")
	actual, err := os.ReadFile(filepath.Join(restored, "rules.db"))
	must(t, err)
	if !bytes.Equal(actual, data) {
		t.Fatal("large file changed")
	}
	for i := 0; i < n; i++ {
		v := strconv.Itoa(i)
		content, err := os.ReadFile(filepath.Join(restored, "fixture-"+v))
		must(t, err)
		if string(content) != v {
			t.Fatal("missing or wrong content")
		}
	}
	noFiles(t, x.store.Dir)
}
