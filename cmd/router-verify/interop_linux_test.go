package main

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Independent consumers of the actual on-wire bytes. This is a test-only
// interoperability check; the operator command requires no external tools.
func TestExternalSignatureAndDigest(t *testing.T) {
	s := newSample(t)
	for _, name := range []string{"openssl", "tar", "sha256sum"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip("optional test tools unavailable")
		}
	}
	version, err := exec.CommandContext(t.Context(), "openssl", "version").Output()
	if err != nil || !bytes.HasPrefix(version, []byte("OpenSSL ")) || bytes.HasPrefix(version, []byte("OpenSSL 1.")) {
		t.Skip("requires OpenSSL 3 or newer for Ed25519 raw verification")
	}
	r, err := inspect(t.Context(), options{archive: s.archive, key: s.key, work: s.work})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{"manifest.json", "manifest.ed25519", "incus.tar.gz"} {
		data, err := exec.CommandContext(t.Context(), "tar", "-xOf", s.archive, name).Output()
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, name), data)
	}
	sig := exec.CommandContext(t.Context(), "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
		"-inkey", s.key, "-sigfile", filepath.Join(dir, "manifest.ed25519"), "-in", filepath.Join(dir, "manifest.json"))
	if err := sig.Run(); err != nil {
		t.Fatal("external signature verification failed", err)
	}
	for p, want := range map[string]string{s.archive: r.ArchiveSHA256, filepath.Join(dir, "incus.tar.gz"): r.NativeSHA256} {
		out, err := exec.CommandContext(t.Context(), "sha256sum", p).Output()
		if err != nil || !strings.HasPrefix(string(out), want+" ") {
			t.Fatal("external checksum mismatch", err)
		}
	}
	s.clean(t)
}
