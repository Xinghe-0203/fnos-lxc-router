package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/lxcmigrate"
)

const (
	testUUID     = "426b6157-3348-4e8a-9985-7e51c94ccdf3"
	testBridge   = "ovs-private"
	testPool     = "private-pool"
	testSnapshot = "private-snapshot"
	testData     = "synthetic-private-guest-data"
)

type sample struct {
	archive, key, work string
	wire, public       []byte
	native             lxcmigrate.Manifest
}

func (s sample) args() []string {
	return []string{"--archive", s.archive, "--trusted-public-key", s.key, "--work-dir", s.work}
}

func sha(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func publicPEM(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func sampleInstance() lxcmigrate.Capture {
	id := lxcmigrate.Identity{ID: strings.Repeat("a", 32), Pool: testPool, UUID: testUUID, Marker: strings.Repeat("b", 64), Fingerprint: strings.Repeat("c", 64)}
	src := lxcmigrate.Source{
		Name: "fnos-router-" + id.ID, Project: "fnos-router", Type: "container", Arch: "x86_64",
		Managed: true, Stopped: true, ManagedVolumes: []string{testPool + "/settings"},
		ExpandedConfig: map[string]string{
			"user.fnos-router.owner": id.Marker, "volatile.uuid": id.UUID, "volatile.base_image": id.Fingerprint,
			"boot.autostart": "false", "security.privileged": "false", "security.nesting": "false",
			"security.guestapi": "false", "security.idmap.isolated": "true", "security.protection.delete": "true",
			"limits.cpu": "1", "limits.memory": "512MiB", "limits.processes": "256",
		},
		ExpandedDevices: map[string]map[string]string{
			"root":  {"type": "disk", "path": "/", "pool": testPool},
			"extra": {"type": "disk", "path": "/etc/openclash", "pool": testPool, "source": "settings", "dependent": "true"},
			"eth0":  {"type": "nic", "nictype": "bridged", "parent": testBridge},
			"tun":   {"type": "unix-char", "path": "/dev/net/tun", "source": "/dev/net/tun"},
		},
	}
	return lxcmigrate.Capture{
		Identity: id, Instance: lxcmigrate.Instance{Source: src, PolicyVerified: true, Profiles: []string{}, ReviewedSnapshots: []string{testSnapshot}},
		Caps: lxcmigrate.Capabilities{Export: true, Dependent: true}, BackupAllowed: true,
	}
}

// Synthetic Incus adapter only. Tests never talk to a daemon or real network.
func syntheticExport(_ context.Context, _ []string, w io.Writer) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, item := range []struct{ name, data string }{
		{"backup/index.yaml", "type: container\n"},
		{"backup/container", ""}, {"backup/container/backup.yaml", "test: fixture\n"},
		{"backup/container/rootfs", ""}, {"backup/container/rootfs/etc", ""},
		{"backup/container/rootfs/etc/openwrt_release", testData},
		{"backup/extra/volume", ""}, {"backup/extra/volume/demo.yaml", testData},
		{"backup/snapshots/" + testSnapshot, ""}, {"backup/snapshots/" + testSnapshot + "/rootfs", ""},
		{"backup/snapshots/" + testSnapshot + "/rootfs/etc", ""},
		{"backup/snapshots/" + testSnapshot + "/rootfs/etc/openwrt_release", testData},
		{"backup/extra/volume-snapshots/" + testSnapshot, ""},
	} {
		h := &tar.Header{Name: item.name, Mode: 0700, Typeflag: tar.TypeDir}
		if item.data != "" {
			h.Size = int64(len(item.data))
			h.Typeflag = tar.TypeReg
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if h.Size != 0 {
			if _, err := io.WriteString(tw, item.data); err != nil {
				return err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func write(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func newSample(t *testing.T) sample {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s := sample{archive: filepath.Join(dir, "private-backup.tar"), key: filepath.Join(dir, "private-trust.pem"), work: filepath.Join(dir, "scratch")}
	if err := os.Mkdir(s.work, 0700); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.public = publicPEM(t, pub)
	write(t, s.key, s.public)
	var out bytes.Buffer
	store := lxcmigrate.Store{Dir: s.work}
	s.native, err = store.Export(t.Context(), sampleInstance(), priv, syntheticExport, &out)
	if err != nil {
		t.Fatal(err)
	}
	s.wire = out.Bytes()
	write(t, s.archive, s.wire)
	return s
}

func (s sample) clean(t *testing.T) {
	t.Helper()
	entries, err := os.ReadDir(s.work)
	if err != nil || len(entries) != 0 {
		t.Fatal("workspace was not cleared", err)
	}
}

func (s sample) private(t *testing.T, out string) {
	t.Helper()
	c := sampleInstance()
	for _, secret := range []string{s.archive, s.key, s.work, testData, testBridge, testPool, testSnapshot, testUUID,
		c.Identity.ID, c.Identity.Marker, c.Identity.Fingerprint, s.native.OwnerDigest, "/etc/openclash", "PUBLIC KEY", "argv"} {
		if strings.Contains(out, secret) {
			t.Fatal("private metadata in diagnostics")
		}
	}
}

func TestSummaryAndIndependentOuterDigest(t *testing.T) {
	s := newSample(t)
	t.Setenv("PATH", t.TempDir())
	for _, pinned := range []bool{true, false} {
		args := s.args()
		if pinned {
			args = append(args, "--expected-sha256", sha(s.wire))
		}
		var out bytes.Buffer
		if err := execute(t.Context(), args, &out); err != nil {
			t.Fatal(err)
		}
		s.private(t, out.String())
		var r report
		dec := json.NewDecoder(&out)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil {
			t.Fatal(err)
		}
		if err := dec.Decode(&r); err != io.EOF {
			t.Fatal("extra output")
		}
		if r.Scope != "archive-only" || r.Format != "fnos-router/incus-v1" || r.Architecture != "x86_64" ||
			r.NativeSHA256 != s.native.SHA256 || r.ArchiveSHA256 != sha(s.wire) || r.ArchiveBytes != int64(len(s.wire)) ||
			r.NativeBytes != s.native.NativeBytes || r.ExpandedBytes != s.native.ExpandedBytes || r.ExpectedSHA256Matched != pinned ||
			!r.NetworkReviewRequired || !r.HasTUN || !r.HasNIC || r.DependentVolumes != 1 || r.Snapshots != 1 ||
			!slices.Contains(r.Checks, "manifest-ed25519") || !slices.Contains(r.Checks, "native-sha256") {
			t.Fatal("incorrect or incomplete public summary")
		}
		s.clean(t)
		for p, want := range map[string][]byte{s.archive: s.wire, s.key: s.public} {
			got, err := os.ReadFile(p)
			if err != nil || !bytes.Equal(want, got) {
				t.Fatal("input mutated", err)
			}
		}
	}
}

func deny(t *testing.T, s sample, args []string, want error) {
	t.Helper()
	var out bytes.Buffer
	err := execute(t.Context(), args, &out)
	if !errors.Is(err, want) || out.Len() != 0 {
		t.Fatal("unsafe or misleading command result", err)
	}
	s.private(t, err.Error())
}

func TestClosedArgumentSet(t *testing.T) {
	s := newSample(t)
	base := s.args()
	for name, args := range map[string][]string{
		"none": nil, "missingKey": base[4:], "missingArchive": base[2:], "missingWork": base[:4],
		"positional": append(base, "archive"), "helpAndInput": append(base, "--help"),
		"duplicateKey":  append(base, "--trusted-public-key", s.key),
		"duplicateWork": append(base, "--work-dir", s.work),
		"emptyKey":      {"--trusted-public-key", "", "--archive", s.archive, "--work-dir", s.work},
		"unsupported":   append(base, "--restore", "yes"), "badDigest": append(base, "--expected-sha256", "xyz"),
		"upperDigest":   append(base, "--expected-sha256", strings.Repeat("A", 64)),
		"wrongAlphabet": append(base, "--expected-sha256", strings.Repeat("z", 64)),
	} {
		t.Run(name, func(t *testing.T) { deny(t, s, args, errArgs) })
	}
	for _, arg := range []string{"-h", "--help"} {
		var out bytes.Buffer
		if err := execute(t.Context(), []string{arg}, &out); err != nil || !strings.Contains(out.String(), "--trusted-public-key") {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := execute(ctx, base, io.Discard); !errors.Is(err, errCancel) {
		t.Fatal(err)
	}
	s.clean(t)
}

func TestMismatchedDigestSignatureAndCorruptInput(t *testing.T) {
	s := newSample(t)
	deny(t, s, append(s.args(), "--expected-sha256", strings.Repeat("a", 64)), errChecksum)
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	write(t, s.key, publicPEM(t, other))
	deny(t, s, s.args(), errIntegrity)
	write(t, s.key, s.public)
	for _, n := range []int{0, 512, len(s.wire) - 1536, len(s.wire) - 1} {
		b := bytes.Clone(s.wire)
		b[n] ^= 1
		write(t, s.archive, b)
		deny(t, s, s.args(), errIntegrity)
	}
	for _, b := range [][]byte{nil, s.wire[:len(s.wire)-1], []byte("not a tar")} {
		write(t, s.archive, b)
		deny(t, s, s.args(), errArchive)
	}
	s.clean(t)
}

func TestOnlyCanonicalEd25519PublicPEM(t *testing.T) {
	s := newSample(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"empty": nil, "trailing": append(bytes.Clone(s.public), 'x'),
		"extra": append(bytes.Clone(s.public), s.public...), "leading": append([]byte("comment\n"), s.public...),
		"private":    bytes.ReplaceAll(s.public, []byte("PUBLIC KEY"), []byte("PRIVATE KEY")),
		"malformed":  pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("invalid")}),
		"notEd25519": publicPEM(t, &other.PublicKey), "zero": publicPEM(t, ed25519.PublicKey(make([]byte, 32))),
		"oversized": bytes.Repeat([]byte("x"), maxPublicKey+1),
	} {
		t.Run(name, func(t *testing.T) { write(t, s.key, b); deny(t, s, s.args(), errKey) })
	}
	write(t, s.key, bytes.ReplaceAll(s.public, []byte("\n"), []byte("\r\n")))
	if err := execute(t.Context(), s.args(), io.Discard); err != nil {
		t.Fatal(err)
	}
	s.clean(t)
}

func TestRejectUnsafeLocalInputs(t *testing.T) {
	s := newSample(t)
	dir := filepath.Dir(s.archive)
	for name, n := range map[string]int{"archive": 1, "key": 3, "work": 5} {
		t.Run(name, func(t *testing.T) {
			want := map[int]error{1: errArchive, 3: errKey, 5: errWork}[n]
			args := s.args()
			link := filepath.Join(dir, name+"-symlink")
			if err := os.Symlink(args[n], link); err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{"relative", "-", "/dev/null", link, dir + "/../" + filepath.Base(dir) + "/scratch", dir + "/missing"} {
				args[n] = p
				deny(t, s, args, want)
			}
			parent := filepath.Join(dir, name+"-parent")
			if err := os.Symlink(dir, parent); err != nil {
				t.Fatal(err)
			}
			args[n] = filepath.Join(parent, filepath.Base(s.args()[n]))
			deny(t, s, args, want)
		})
	}
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	a := s.args()
	a[1] = fifo
	deny(t, s, a, errArchive)
	for p, bad := range map[string]os.FileMode{s.archive: 0644, s.key: 0664, s.work: 0755} {
		orig, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, bad); err != nil {
			t.Fatal(err)
		}
		deny(t, s, s.args(), map[string]error{s.archive: errArchive, s.key: errKey, s.work: errWork}[p])
		if err := os.Chmod(p, orig.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(s.archive, filepath.Join(dir, "second-name")); err != nil {
		t.Fatal(err)
	}
	deny(t, s, s.args(), errArchive)
	s.clean(t)
}

func TestEntryPoint(t *testing.T) {
	if os.Getenv("ROUTER_VERIFY_TEST_MAIN") == "1" {
		i := slices.Index(os.Args, "--")
		if i < 0 {
			t.Fatal("test harness")
		}
		os.Args = append([]string{"router-verify"}, os.Args[i+1:]...)
		main()
		os.Exit(0)
	}
	s := newSample(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, ok := range []bool{true, false} {
		args := s.args()
		if !ok {
			args = append(args, "--expected-sha256", strings.Repeat("b", 64))
		}
		cmd := exec.CommandContext(t.Context(), exe, append([]string{"-test.run=^TestEntryPoint$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "ROUTER_VERIFY_TEST_MAIN=1", "PATH=/nonexistent")
		var out, diagnostics bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &diagnostics
		err := cmd.Run()
		if (err == nil) != ok || (ok && (!json.Valid(out.Bytes()) || diagnostics.Len() != 0)) ||
			(!ok && (out.Len() != 0 || strings.TrimSpace(diagnostics.String()) != errChecksum.Error())) {
			t.Fatal("incorrect process status or output", err)
		}
		s.private(t, out.String()+diagnostics.String())
		s.clean(t)
	}
}
