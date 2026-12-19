package lxcmigrate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	oldUUID    = "c41dea04-abde-4e86-aa57-88381c40e0bb"
	newUUID    = "be60fa85-86ca-456c-a2c1-7d789fb5834a"
	bridgeUUID = "c056e526-f647-47ac-81f4-11b47c204c54"
)

func capture() Capture {
	id := Identity{ID: strings.Repeat("a", 32), Pool: "nas", UUID: oldUUID, Marker: strings.Repeat("b", 64), Fingerprint: strings.Repeat("c", 64)}
	src := source()
	src.Name = id.name()
	src.ExpandedConfig = map[string]string{
		ownerKey: id.Marker, "volatile.uuid": id.UUID, "volatile.base_image": id.Fingerprint,
		"boot.autostart": "false", "security.privileged": "false", "security.nesting": "false",
		"security.guestapi": "false", "security.idmap.isolated": "true", "security.protection.delete": "true",
		"limits.cpu": "1", "limits.memory": "512MiB", "limits.processes": "256",
	}
	return Capture{Identity: id, Instance: Instance{Source: src, PolicyVerified: true, Profiles: []string{}, ReviewedSnapshots: []string{"snap0"}}, Caps: capabilities(), BackupAllowed: true}
}

func receiver() Receiver {
	return Receiver{
		Candidate: Identity{ID: strings.Repeat("d", 32), Pool: "nas", Marker: strings.Repeat("e", 64), Fingerprint: strings.Repeat("c", 64)},
		Arch:      "x86_64", Project: project, Bridge: "ovs-2", Caps: capabilities(),
		Pools: []string{"nas"}, Instances: []string{}, Volumes: []string{}, OVS: []Bridge{{"ovs-2", bridgeUUID}},
		FreeBytes: 1 << 30, RuntimeVerified: true, PolicyVerified: true, TUNAllowed: true, DisconnectedNICAllowed: true,
	}
}

func restored() Instance {
	i := capture().Instance
	dst := receiver()
	i.Name = dst.Candidate.name()
	i.ExpandedConfig[ownerKey] = dst.Candidate.Marker
	i.ExpandedConfig["volatile.uuid"] = newUUID
	i.ExpandedDevices["eth0"]["parent"] = dst.Bridge
	i.ExpandedDevices["eth0"]["attached"] = "false"
	i.ExpandedDevices["eth0"]["connected"] = "false"
	return i
}

// All guest data and Incus observations below are synthetic. The gzip, tar,
// signature, disk staging and byte-for-byte checks run for real.
type member struct {
	name string
	kind byte
	body string
}

func files() []member {
	return []member{
		{"backup/index.yaml", tar.TypeReg, "name: " + capture().Identity.name() + "\ntype: container\n"},
		{"backup/container/", tar.TypeDir, ""},
		{"backup/container/backup.yaml", tar.TypeReg, "test: synthetic\n"},
		{"backup/container/rootfs/", tar.TypeDir, ""},
		{"backup/container/rootfs/etc", tar.TypeDir, ""},
		{"backup/container/rootfs/etc/config", tar.TypeDir, ""},
		{"backup/container/rootfs/etc/config/openclash", tar.TypeReg, "config openclash 'config'\n option enable '0'\n"},
		{"backup/container/rootfs/etc/clash", tar.TypeSymlink, "/etc/config/openclash"},
		{"backup/container/rootfs/etc/alias", tar.TypeLink, "backup/container/rootfs/etc/config/openclash"},
		{"backup/config/volume", tar.TypeDir, ""},
		{"backup/config/volume/规则.yaml", tar.TypeReg, "rules: []\n"},
		{"backup/data/volume", tar.TypeDir, ""},
		{"backup/data/volume/core", tar.TypeReg, "\x00\xff synthetic binary \x00"},
		{"backup/snapshots/snap0", tar.TypeDir, ""},
		{"backup/snapshots/snap0/rootfs", tar.TypeDir, ""},
		{"backup/snapshots/snap0/rootfs/etc", tar.TypeDir, ""},
		{"backup/snapshots/snap0/rootfs/etc/config", tar.TypeDir, ""},
		{"backup/snapshots/snap0/rootfs/etc/config/openclash", tar.TypeReg, "config openclash 'previous'\n"},
		{"backup/data/volume-snapshots/snap0", tar.TypeDir, ""},
		{"backup/config/volume-snapshots/snap0", tar.TypeDir, ""},
	}
}

func tarData(t testing.TB, items []member) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, item := range items {
		h := &tar.Header{Name: item.name, Typeflag: item.kind, Mode: 0600}
		if item.kind == tar.TypeReg {
			h.Size = int64(len(item.body))
			if item.name == "backup/data/volume/core" {
				h.Mode, h.Uid, h.Gid = 0755, 8123, 8234
				h.Xattrs = map[string]string{"user.test": "keep xattrs"}
			}
		} else if item.kind == tar.TypeLink || item.kind == tar.TypeSymlink {
			h.Linkname = item.body
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := io.WriteString(tw, item.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gzipData(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func feed(b []byte) NativeExporter {
	return func(_ context.Context, _ []string, w io.Writer) error { _, err := w.Write(b); return err }
}

type fixture struct {
	store        Store
	key          ed25519.PrivateKey
	pub          ed25519.PublicKey
	native, wire []byte
	manifest     Manifest
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store := Store{Dir: dir}
	b := tarData(t, files())
	native := gzipData(t, b)
	var dst bytes.Buffer
	m, err := store.Export(t.Context(), capture(), key, func(ctx context.Context, argv []string, w io.Writer) error {
		if !slices.Equal(argv, []string{"incus", "--force-local", "--project", project, "export", capture().Identity.name(), "-", "--compression=gzip"}) {
			t.Fatal("nonportable plan", argv)
		}
		return feed(native)(ctx, argv, w)
	}, &dst)
	if err != nil {
		t.Fatal(err)
	}
	if m.SHA256 != digest(native) || m.NativeBytes != int64(len(native)) || m.ExpandedBytes != int64(len(b)) {
		t.Fatal("incorrect lengths or digest")
	}
	assertEmpty(t, store)
	return fixture{store, key, pub, native, dst.Bytes(), m}
}

func (f fixture) verified(t *testing.T) *Verified {
	t.Helper()
	v, err := f.store.Verify(t.Context(), bytes.NewReader(f.wire), f.pub)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := v.Close(); err != nil {
			t.Error(err)
		}
	})
	assertEmpty(t, f.store)
	return v
}

func assertEmpty(t *testing.T, s Store) {
	t.Helper()
	entries, err := os.ReadDir(s.Dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("temporary files leaked", len(entries), err)
	}
}

func TestSignedPortableOfflineRoundtrip(t *testing.T) {
	f := newFixture(t)
	v := f.verified(t)
	stat, err := v.state.f.Stat()
	if err != nil || stat.Mode().Perm() != 0600 {
		t.Fatal("not a private stage", err)
	}
	if bytes.Contains(f.wire, []byte(capture().Identity.Marker)) || bytes.Contains(f.wire, f.key) {
		t.Fatal("unexpected private fields in outer envelope")
	}
	r := receiver()
	p, err := v.Preflight(r)
	if err != nil || !p.OfflineOnly || p.Bridge != "ovs-2" || p.Manifest.Instance.OriginalBridge != "ovs-1" || p.Reference == "" {
		t.Fatal("incorrect preview", err)
	}
	b, err := json.Marshal(p)
	if err != nil || bytes.Contains(b, []byte(r.Candidate.Marker)) || bytes.Contains(b, []byte("argv")) {
		t.Fatal("unsafe preview")
	}
	// Returned data must not be an alias for authenticated operation state.
	p.Manifest.Mounts[0].Path = "/elsewhere"
	p.Manifest.Snapshots[0] = "new"
	p.Manifest.Instance.Volumes[0] = "nas/other"
	v.Manifest().Instance.Volumes[1] = "nas/unknown"
	id, err := v.Restore(t.Context(), Approval{p.Reference, true}, func(context.Context) (Receiver, error) { return r, nil },
		func(_ context.Context, args []string, in io.Reader) (Instance, error) {
			want := []string{"incus", "--force-local", "--project", project, "import", "-", r.Candidate.name(), "--copy", "--storage", "nas", "--config", "boot.autostart=false", "--device", "eth0,parent=ovs-2", "--device", "eth0,attached=false", "--device", "eth0,connected=false", "--device", "eth0,hwaddr=", "--device", "eth0,ipv4.address=", "--device", "eth0,ipv6.address=", "--config", ownerKey + "=" + r.Candidate.Marker}
			if !slices.Equal(args, want) {
				t.Fatal("restore argv mismatch")
			}
			got, err := io.ReadAll(in)
			if err != nil || !bytes.Equal(got, f.native) {
				t.Fatal("native bytes changed", err)
			}
			return restored(), nil
		})
	if err != nil || id.UUID != newUUID || id.Marker != r.Candidate.Marker || id.ID != r.Candidate.ID {
		t.Fatal("destination not verified", err)
	}
	if _, err := v.Preflight(r); !errors.Is(err, ErrApproval) {
		t.Fatal("consumed stream reopened")
	}
}

func TestStandardTarAndIndependentSignature(t *testing.T) {
	f := newFixture(t)
	tr := tar.NewReader(bytes.NewReader(f.wire))
	read := func(name string) []byte {
		h, err := tr.Next()
		if err != nil || h.Name != name || h.Mode != 0600 || h.Typeflag != tar.TypeReg {
			t.Fatal("invalid tar member", name, err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	m, sig, native := read(manifestName), read(signatureName), read(nativeName)
	if !ed25519.Verify(f.pub, m, sig) || !bytes.Equal(native, f.native) {
		t.Fatal("independent verification failed")
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Fatal("unwanted tar member")
	}
	tool, err := exec.LookPath("tar")
	if err != nil {
		t.Skip("system tar unavailable")
	}
	cmd := exec.CommandContext(t.Context(), tool, "-xOf", "-", nativeName)
	cmd.Stdin = bytes.NewReader(f.wire)
	raw, err := cmd.Output()
	if err != nil || !bytes.Equal(raw, f.native) {
		t.Fatal("system tar raw byte mismatch", err)
	}
}

func TestStoreRequiresPrivateDirectory(t *testing.T) {
	f := newFixture(t)
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(f.store.Dir, link); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"", ".", link, f.store.Dir + "/../" + filepath.Base(f.store.Dir)} {
		if _, err := (Store{Dir: dir}).spool(); err == nil {
			t.Fatal("unsafe path accepted", dir)
		}
	}
	if err := os.Chmod(f.store.Dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.spool(); err == nil {
		t.Fatal("shared directory accepted")
	}
}
