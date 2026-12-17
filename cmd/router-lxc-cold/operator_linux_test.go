package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcportable"
)

const sourceID = "a17dbeef01234567a17dbeef01234567"
const ticket = "123456789abcdeff123456789abcdeff"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal("fixture failed", err)
	}
}

// The test wire is independent of the export implementation. Every verify
// operation below uses the real decoder; no privileged chown or daemon.
func packet(t *testing.T, key ed25519.PrivateKey, payload string, lan ...[2]string) (lxcportable.Manifest, []byte) {
	t.Helper()
	raw, entries, size := fixtureTar(t, payload, lan...)
	m := lxcportable.Manifest{SourceID: sourceID, SourceBinding: sum([]byte("synthetic-binding")), Revision: 2, Arch: runtime.GOARCH, SHA256: sum(raw), TarBytes: int64(len(raw)), DataBytes: size, Entries: entries}
	b, err := json.Marshal(m)
	must(t, err)
	head := binary.BigEndian.AppendUint32([]byte("fnos-router/native-lxc-rootfs/v1\n"), uint32(len(b)))
	head = append(head, b...)
	return m, append(append(head, ed25519.Sign(key, head)...), raw...)
}

// Build the expected target inventory independently without signing it.
func fixtureTar(t *testing.T, payload string, lan ...[2]string) ([]byte, int, int64) {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	var entries int
	var size int64
	add := func(path string, kind byte, mode int64, data string) {
		h := &tar.Header{Name: path, Typeflag: kind, Mode: mode, Format: tar.FormatPAX, ModTime: time.Unix(1700000000, 123456789).UTC()}
		if kind == tar.TypeSymlink {
			h.Linkname = data
			data = ""
		}
		h.Size = int64(len(data))
		must(t, w.WriteHeader(h))
		if data != "" {
			_, err := io.WriteString(w, data)
			must(t, err)
		}
		size += h.Size
		entries++
	}
	add(".", tar.TypeDir, 0755, "")
	add("bin", tar.TypeDir, 0755, "")
	add("bin/sh", tar.TypeReg, 0755, "fixture only")
	add("etc", tar.TypeDir, 0755, "")
	if len(lan) == 1 {
		add("etc/config", tar.TypeDir, 0700, "")
		add("etc/config/dhcp", tar.TypeReg, 0600, lan[0][1])
		add("etc/config/network", tar.TypeReg, 0600, lan[0][0])
	}
	add("etc/openwrt_release", tar.TypeReg, 0644, payload)
	add("sbin", tar.TypeDir, 0755, "")
	add("sbin/init", tar.TypeSymlink, 0777, "../bin/sh")
	must(t, w.Close())
	return buf.Bytes(), entries, size
}

type controller struct {
	expectedDigest                                       string
	e                                                    lxclocal.Evidence
	location                                             [32]byte
	inspect, lock, receiver, stage, populated, readbacks int
	drift, busy, wrongReceipt, occupied                  bool
	touched                                              func()
	onLease                                              func()
}

func (c *controller) Inspect(ctx context.Context, id string) (lxclocal.Evidence, error) {
	c.inspect++
	return c.e, nil
}
func (c *controller) WithStoppedIdentity(ctx context.Context, id string, fn func(string, [32]byte, uint64) error) error {
	c.lock++
	if c.onLease != nil {
		c.onLease()
	}
	identity := c.e.Identity
	if c.drift {
		identity[0] ^= 1
	}
	return fn("", identity, c.e.Revision)
}
func (c *controller) FreshReceiver(ctx context.Context, d string, uid, gid uint32) ([32]byte, error) {
	c.receiver++
	if c.occupied || d != c.expectedDigest || uid != 700000 || gid != 900000 {
		return [32]byte{}, lxclocal.ErrOwnership
	}
	return c.location, nil
}
func (c *controller) WithReviewedMapping(ctx context.Context, d string, uid, gid uint32, expected [32]byte, populate func(string) error) error {
	c.stage++
	if c.busy || d != c.expectedDigest || expected != c.location || uid != 700000 || gid != 900000 {
		return denied
	}
	if c.touched != nil {
		c.touched()
	}
	if err := populate(""); err != nil {
		return err
	}
	c.populated++
	return nil
}
func (c *controller) CheckPrepared(ctx context.Context, d string, uid, gid uint32) (lxclocal.Prepared, error) {
	c.readbacks++
	if d != c.expectedDigest {
		return lxclocal.Prepared{}, denied
	}
	p := lxclocal.Prepared{RootfsSHA256: d, Mapping: lxclocal.Mapping{UIDBase: uid, GIDBase: gid}, Identity: sha256.Sum256([]byte("prepared")), Receiver: c.location}
	if c.wrongReceipt {
		p.Receiver[0] ^= 1
	}
	return p, nil
}

// Emulate only the two operations requiring shifted ownership. The actual
// portable scanner/writer has separate, unprivileged round-trip fixtures.
type model struct {
	lxcportable.Store
	*fixture
}

func (s model) Export(ctx context.Context, src lxcportable.Source, id string, key ed25519.PrivateKey, out io.Writer) (lxcportable.Manifest, error) {
	var m lxcportable.Manifest
	err := src.WithStoppedIdentity(ctx, id, func(_ string, _ [32]byte, _ uint64) error {
		var wire []byte
		m, wire = packet(s.t, key, s.payload, s.sourcePair...)
		_, err := out.Write(wire)
		return err
	})
	return m, err
}
func (s model) Restore(ctx context.Context, in io.Reader, key ed25519.PublicKey, m lxcportable.Manifest, dest lxcportable.Destination, mp lxcportable.Mapping) error {
	got, err := s.Store.Verify(ctx, in, key)
	if err != nil || got != m {
		return denied
	}
	return dest.WithPreparedMapping(ctx, m.SHA256, mp.UIDBase, mp.GIDBase, func(string) error { return nil })
}

type fixture struct {
	t              *testing.T
	dir            string
	req            request
	controller     *controller
	key            ed25519.PrivateKey
	pub            ed25519.PublicKey
	wire           []byte
	now            time.Time
	realRestore    bool
	payload        string
	sourcePair     [][2]string
	badMeasurement bool
}

func (x *fixture) path(leaf string) string { return filepath.Join(x.dir, leaf) }
func (x *fixture) write(leaf string, b []byte) {
	x.t.Helper()
	temp := x.path("synthetic-file")
	must(x.t, os.WriteFile(temp, b, 0400))
	must(x.t, os.Rename(temp, x.path(leaf)))
}
func (x *fixture) read(leaf string) []byte {
	x.t.Helper()
	b, err := os.ReadFile(x.path(leaf))
	must(x.t, err)
	return b
}
func (x *fixture) absent(leaf string) {
	x.t.Helper()
	if _, err := os.Lstat(x.path(leaf)); !os.IsNotExist(err) {
		x.t.Fatal("unexpected output", leaf)
	}
}
func (x *fixture) allow() {
	b := x.read(ticket + ".review")
	x.write(ticket+".allow", []byte("APPROVE "+x.req.Action+" "+sum(b)+"\n"))
}
func (x *fixture) do(verb string) error { return x.runTo(verb, io.Discard) }
func (x *fixture) runTo(verb string, output io.Writer) error {
	v, err := openVault(x.dir)
	if err != nil {
		return err
	}
	defer v.close()
	return run(x.t.Context(), verb, v, x.controller, func(n int64) transfer {
		s := lxcportable.Store{Dir: x.path("spool"), MaxTarBytes: n}
		if x.realRestore {
			return s
		}
		return model{s, x}
	}, func() time.Time { return x.now }, output)
}
func base(t *testing.T, action string, lan ...[2]string) *fixture {
	t.Helper()
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0700))
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	x := &fixture{t: t, dir: dir, key: key, pub: pub, sourcePair: lan, now: time.Unix(1800000000, 0), payload: "DISTRIB_ID='fixture'\n"}
	x.controller = &controller{e: lxclocal.Evidence{Status: lxclocal.Status{ID: sourceID, State: "stopped", Identity: sha256.Sum256([]byte("fake identity")), Revision: 2}, NoNIC: true}, location: sha256.Sum256([]byte("fake receiver"))}
	must(t, os.Mkdir(x.path("spool"), 0700))
	must(t, os.WriteFile(x.path(".lock"), nil, 0600))
	host := sha256.Sum256([]byte("fake-local-workstation-pin"))
	x.write("host.pin", host[:])
	der, err := x509.MarshalPKIXPublicKey(pub)
	must(t, err)
	pemPub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	x.write("source.pub", pemPub)
	r := request{Version: 1, Ticket: ticket, Action: action, Host: sum(host[:]), Signer: sum(pemPub), Limit: 8 << 20, SourceID: sourceID}
	m, wire := packet(t, key, x.payload, lan...)
	x.wire = wire
	x.controller.expectedDigest = m.SHA256
	if action == "export" {
		secret, err := x509.MarshalPKCS8PrivateKey(key)
		must(t, err)
		x.write("source.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret}))
	} else {
		r.SourceBinding = m.SourceBinding
		r.Revision = m.Revision
		r.Rootfs = m.SHA256
		r.Artifact = sum(wire)
		x.write(r.Artifact+".incoming", wire)
		if action == "restore" {
			r.UID = 700000
			r.GID = 900000
		}
	}
	x.req = r
	x.write("request.json", encode(r))
	return x
}
func TestExclusiveReviewedExportAndReadback(t *testing.T) {
	x := base(t, "export")
	if err := x.do("export"); err == nil {
		t.Fatal("unreviewed export")
	}
	x.absent(".pending")
	must(t, x.do("review-export"))
	x.absent(ticket + ".cold")
	if err := x.do("export"); err == nil {
		t.Fatal("without approval")
	}
	x.allow()
	must(t, x.do("export"))
	var result receipt
	b := x.read(ticket + ".receipt")
	if !decode(b, &result) || result.Result != "exported" || result.Review.Artifact != sum(x.wire) || result.Approved != sum(x.read(ticket+".review")) {
		t.Fatal("bad export receipt")
	}
	if bytes.Contains(b, x.key.Seed()) || bytes.Contains(b, []byte(x.payload)) || bytes.Contains(b, x.read("host.pin")) {
		t.Fatal("secret in receipt")
	}
	cold := x.read(ticket + ".cold")
	if !bytes.Equal(cold, x.wire) {
		t.Fatal("not the reviewed archive")
	}
	if x.controller.lock != 2 || x.controller.stage != 0 || x.controller.receiver != 0 {
		t.Fatal("wrong runtime operations")
	}
	if err := x.do("export"); err == nil {
		t.Fatal("replay")
	}
	if !bytes.Equal(cold, x.read(ticket+".cold")) {
		t.Fatal("existing output changed")
	}
	x.absent(".pending")
	x.absent(ticket + ".part")
}
func TestVerifyOnlyAndPreparedRestore(t *testing.T) {
	x := base(t, "verify")
	x.realRestore = true
	must(t, x.do("verify"))
	var out receipt
	if !decode(x.read(ticket+".receipt"), &out) || out.Result != "verified-only" || out.Review.Receiver != "" || x.controller.receiver != 0 {
		t.Fatal("verify unexpectedly requested target")
	}
	x.absent(ticket + ".review")
	if err := x.do("restore"); err == nil {
		t.Fatal("verification became approval")
	}

	y := base(t, "restore")
	must(t, y.do("verify"))
	if y.controller.stage != 0 {
		t.Fatal("verify mutated target")
	}
	y.allow()
	must(t, y.do("restore"))
	if !decode(y.read(ticket+".receipt"), &out) || out.Result != "prepared-only" || !hexValue(out.Prepared, 64) {
		t.Fatal("missing sealed readback")
	}
	if y.controller.inspect != 0 || y.controller.receiver != 2 || y.controller.stage != 1 || y.controller.populated != 1 || y.controller.readbacks != 1 {
		t.Fatal("unexpected lifecycle action")
	}
	y.absent(".pending")
	if err := y.do("restore"); err == nil || y.controller.stage != 1 {
		t.Fatal("duplicate prepare")
	}
}
func TestRealRestoreStopsBeforeUnavailableMapping(t *testing.T) {
	x := base(t, "restore")
	x.realRestore = true
	must(t, x.do("verify"))
	x.allow()
	x.controller.busy = true // no populate callback can run
	if err := x.do("restore"); !errors.Is(err, pending) || x.controller.stage != 1 || x.controller.populated != 0 {
		t.Fatal("receiver not enforced", err)
	}
	x.absent(ticket + ".receipt")
	if err := x.do("restore"); !errors.Is(err, pending) || x.controller.stage != 1 {
		t.Fatal("uncertain outcome retried")
	}
}
func TestTamperingAndUnplannedInputFailBeforeWrites(t *testing.T) {
	for _, name := range []string{"host", "key", "wrong-identity", "revision", "unknown", "duplicate", "key-as-archive", "corrupt", "suffix", "wrong-owner-mode", "link", "hardlink", "fifo", "acl", "over-limit", "op", "zero-map", "stale-allow"} {
		t.Run(name, func(t *testing.T) {
			x := base(t, "restore")
			nameIn := x.req.Artifact + ".incoming"
			raw := encode(x.req)
			switch name {
			case "host":
				x.req.Host = sum([]byte("wrong target"))
				x.write("request.json", encode(x.req))
			case "key":
				x.req.Signer = sum([]byte("wrong key"))
				x.write("request.json", encode(x.req))
			case "wrong-identity":
				x.req.SourceBinding = sum([]byte("wrong source"))
				x.write("request.json", encode(x.req))
			case "revision":
				x.req.Revision += 2
				x.write("request.json", encode(x.req))
			case "unknown":
				x.write("request.json", append(raw[:len(raw)-2], []byte(",\"other\":2}\n")...))
			case "duplicate":
				x.write("request.json", append(raw[:len(raw)-2], []byte(",\"version\":1}\n")...))
			case "key-as-archive":
				x.write(nameIn, x.read("source.pub"))
			case "corrupt":
				x.wire[len(x.wire)-309] ^= 1
				x.write(nameIn, x.wire)
			case "suffix":
				x.write(nameIn, append(x.wire, 0))
			case "wrong-owner-mode":
				must(t, os.Chmod(x.path(nameIn), 0644))
			case "link":
				must(t, os.Rename(x.path(nameIn), x.path("unsafe")))
				must(t, os.Symlink("unsafe", x.path(nameIn)))
			case "hardlink":
				must(t, os.Link(x.path("source.pub"), x.path("unsafe")))
			case "fifo":
				must(t, os.Remove(x.path(nameIn)))
				must(t, syscall.Mkfifo(x.path(nameIn), 0400))
			case "acl":
				err := syscall.Setxattr(x.path("spool"), "user.synthetic", []byte("x"), 0)
				if err == syscall.ENOTSUP || err == syscall.EPERM {
					t.Skip("test fs disallows user attrs")
				}
				must(t, err)
			case "over-limit":
				x.req.Limit = 1024
				x.write("request.json", encode(x.req))
			case "op":
				x.req.Action = "start"
				x.write("request.json", encode(x.req))
			case "zero-map":
				x.req.UID = 0
				x.write("request.json", encode(x.req))
			case "stale-allow":
				x.write(ticket+".allow", []byte("stale"))
			}
			if err := x.do("verify"); err == nil || x.controller.stage != 0 {
				t.Fatal("bad input passed")
			}
			x.absent(ticket + ".review")
			x.absent(ticket + ".receipt")
			x.absent(".pending")
		})
	}
}
func TestReviewPinsApprovalAndClock(t *testing.T) {
	for _, name := range []string{"rewrite", "replace-same-archive", "other-allocation", "new-machine", "wrong-allow", "expired", "backward", "unrelated-receipt", "moved-spool"} {
		t.Run(name, func(t *testing.T) {
			x := base(t, "restore")
			must(t, x.do("verify"))
			x.allow()
			switch name {
			case "rewrite":
				x.write("request.json", encode(x.req))
			case "replace-same-archive":
				x.write(x.req.Artifact+".incoming", x.wire)
			case "other-allocation":
				x.controller.location[0] ^= 1
			case "new-machine":
				x.write("host.pin", bytes.Repeat([]byte{1}, 32))
			case "wrong-allow":
				x.write(ticket+".allow", []byte("APPROVE restore "+strings.Repeat("a", 64)+"\n"))
			case "expired":
				x.now = x.now.Add(ttl * time.Second)
			case "backward":
				x.now = x.now.Add(-time.Second)
			case "unrelated-receipt":
				x.write(ticket+".receipt", []byte("preexisting"))
			case "moved-spool":
				must(t, os.Rename(x.path("spool"), x.path("before")))
				must(t, os.Mkdir(x.path("spool"), 0700))
			}
			if err := x.do("restore"); err == nil || x.controller.stage != 0 {
				t.Fatal("stale approval crossed write barrier")
			}
			x.absent(".pending")
		})
	}
}
func TestLosingCertaintyPreservesBarrier(t *testing.T) {
	for _, name := range []string{"source-lock", "changed-content", "after-prepare", "inode-change-under-lock"} {
		t.Run(name, func(t *testing.T) {
			action, review := "export", "review-export"
			if name == "after-prepare" || name == "inode-change-under-lock" {
				action, review = "restore", "verify"
			}
			x := base(t, action)
			must(t, x.do(review))
			x.allow()
			switch name {
			case "source-lock":
				x.controller.drift = true
			case "changed-content":
				x.payload += "changed"
			case "after-prepare":
				x.controller.wrongReceipt = true
			case "inode-change-under-lock":
				x.controller.touched = func() { x.write(x.req.Artifact+".incoming", x.wire) }
			}
			if err := x.do(action); !errors.Is(err, pending) {
				t.Fatal("no barrier", err)
			}
			if name == "inode-change-under-lock" && x.controller.populated != 0 {
				t.Fatal("changed after artifact verification")
			}
			if err := x.do(action); !errors.Is(err, pending) {
				t.Fatal("repeat accepted")
			}
			x.absent(ticket + ".cold")
			x.absent(ticket + ".receipt")
		})
	}
}
func TestLocalCLIContractAndVault(t *testing.T) {
	for _, args := range [][]string{nil, {"export", "secret"}, {"--source=x"}, {"restore", "--force"}, {"start"}, {"verify", "-"}, {"."}} {
		if known(args) || execute(args) == nil {
			t.Fatal("unexpected arguments accepted")
		}
	}
	x := base(t, "export")
	v, err := openVault(x.dir)
	must(t, err)
	if other, err := openVault(x.dir); err == nil {
		other.close()
		t.Fatal("overlap")
	}
	v.close()
	x.controller.e.State = "running"
	if err := x.do("review-export"); err == nil {
		t.Fatal("running accepted")
	}
	x.controller.e.State = "stopped"
	_, different, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	secret, err := x509.MarshalPKCS8PrivateKey(different)
	must(t, err)
	x.write("source.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret}))
	if err := x.do("review-export"); err == nil {
		t.Fatal("wrong signer")
	}
	x.absent(ticket + ".review")
	x = base(t, "export")
	x.write(ticket+".cold", []byte("existing"))
	if err := x.do("review-export"); err == nil || string(x.read(ticket+".cold")) != "existing" {
		t.Fatal("overwrote output")
	}
}
func TestFramePinMustReachEOF(t *testing.T) {
	x := base(t, "verify")
	f, err := os.Open(x.path(x.req.Artifact + ".incoming"))
	must(t, err)
	defer f.Close()
	b := sha256.Sum256(x.wire)
	w := newWire(f, int64(len(x.wire)), hex.EncodeToString(b[:]))
	if _, err = io.CopyN(io.Discard, w, int64(len(x.wire))); err != nil || w.done {
		t.Fatal("premature completion")
	}
	if _, err = w.Read(make([]byte, 1)); err != io.EOF || !w.done {
		t.Fatal("missing final digest")
	}
	w = newWire(f, int64(len(x.wire)), sum([]byte("wrong")))
	if _, err = io.Copy(io.Discard, w); err == nil || w.done {
		t.Fatal("wrong wire digest accepted")
	}
}

func TestDestinationAppearedDuringPublish(t *testing.T) {
	x := base(t, "export")
	must(t, x.do("review-export"))
	x.allow()
	x.controller.onLease = func() { x.write(ticket+".cold", []byte("preexisting during lock")) }
	if err := x.do("export"); !errors.Is(err, pending) {
		t.Fatal("publication race ignored")
	}
	if string(x.read(ticket+".cold")) != "preexisting during lock" {
		t.Fatal("file overwritten")
	}
	x.absent(ticket + ".receipt")
	if err := x.do("export"); !errors.Is(err, pending) {
		t.Fatal("no global barrier")
	}
}

func TestPrivateRootAndCryptographicInputs(t *testing.T) {
	for _, name := range []string{"ancestor-link", "parent-mode", "spool-link", "lock-mode", "host-length", "wrong-pem", "duplicate-pem", "permissive-key", "receiver-changed", "identity-unsettled", "nonce-changed"} {
		t.Run(name, func(t *testing.T) {
			x := base(t, "export")
			switch name {
			case "ancestor-link":
				alias := filepath.Join(t.TempDir(), "not-trusted")
				must(t, os.Symlink(filepath.Dir(x.dir), alias))
				x.dir = filepath.Join(alias, filepath.Base(x.dir))
			case "parent-mode":
				must(t, os.Chmod(x.dir, 0750))
			case "spool-link":
				must(t, os.Rename(x.path("spool"), x.path("original")))
				must(t, os.Symlink("original", x.path("spool")))
			case "lock-mode":
				must(t, os.Chmod(x.path(".lock"), 0644))
			case "host-length":
				x.write("host.pin", []byte("not a secure local identifier"))
			case "wrong-pem":
				x.write("source.key", x.read("source.pub"))
			case "duplicate-pem":
				b := x.read("source.key")
				x.write("source.key", append(b, b...))
			case "permissive-key":
				must(t, os.Chmod(x.path("source.key"), 0600))
			case "receiver-changed":
				x.controller.e.NoNIC = false
			case "identity-unsettled":
				x.controller.e.Identity = [32]byte{}
			case "nonce-changed":
				x.controller.e.Revision = 3
			}
			if err := x.do("review-export"); err == nil {
				t.Fatal("input wrongly trusted")
			}
			x.absent(ticket + ".review")
			x.absent(".pending")
		})
	}
}
func TestApprovalGuidesAndPinsExactReview(t *testing.T) {
	x := base(t, "restore")
	must(t, x.do("verify"))
	x.allow()
	var p review
	if !decode(x.read(ticket+".review"), &p) {
		t.Fatal("review syntax")
	}
	p.Nonce = "aaff0011223344556677889900112233"
	x.write(ticket+".review", encode(p))
	if err := x.do("restore"); err == nil || x.controller.stage != 0 {
		t.Fatal("stale confirmation")
	}
	x.absent(".pending")
	x = base(t, "export")
	must(t, x.do("review-export"))
	x.allow()
	x.controller.e.Revision += 2
	if err := x.do("export"); err == nil {
		t.Fatal("source generation changed")
	}
	x.absent(".pending")
	x.absent(ticket + ".cold")
}

func TestKnownOccupiedRestoreRefusedBeforeBarrier(t *testing.T) {
	for _, verb := range []string{"verify", "restore"} {
		t.Run(verb, func(t *testing.T) {
			x := base(t, "restore")
			x.realRestore = true
			if verb == "restore" {
				must(t, x.do("verify"))
				x.allow()
			}
			x.controller.occupied = true
			if err := x.do(verb); !errors.Is(err, denied) {
				t.Fatalf("known conflict should fail before commit: %v", err)
			}
			if verb == "verify" {
				x.absent(ticket + ".review")
			}
			x.absent(".pending")
			x.absent(ticket + ".receipt")
			if x.controller.stage != 0 || x.controller.populated != 0 || x.controller.readbacks != 0 {
				t.Fatal("preflight conflict attempted to stage or consume a disk")
			}
			if !bytes.Equal(x.read(x.req.Artifact+".incoming"), x.wire) {
				t.Fatal("incoming backup changed")
			}
		})
	}
}
