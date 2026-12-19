package openclashmeta

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/downloads"
)

// Opt-in offline source pin verification, no physical guest or plugin install.
// Neither the package database nor the key material is logged.
func TestGuestRelease24ReadOnlySource(t *testing.T) {
	dir := os.Getenv("FNOS_OPENCLASH_READONLY_24")
	if dir == "" {
		t.Skip("no offline 24/downloads cache supplied")
	}
	if !filepath.IsAbs(dir) {
		t.Fatal("expected absolute downloads path")
	}
	m := downloads.New(dir)
	p := pinned24()
	plugin, err := m.ReadPinnedIPK(t.Context(), "openclash-ipk")
	if err != nil {
		t.Fatal("cannot read original pinned IPK")
	}
	if _, err := verifiedPlugin(strings.NewReader(plugin), p.guest); err != nil {
		t.Fatal("plugin digest or control does not match")
	}
	f, err := m.OpenRootFS(t.Context(), rootSlot)
	if err != nil {
		t.Fatal("missing or changed rootfs")
	}
	defer f.Close()
	hsh := sha256.New()
	gz, err := gzip.NewReader(io.TeeReader(f, hsh))
	if err != nil {
		t.Fatal("invalid rootfs stream")
	}
	defer gz.Close()
	body := &io.LimitedReader{R: gz, N: (2 << 30) + 1}
	tr := tar.NewReader(body)
	var keys []string
	keyFiles := map[string][]byte{}
	var inventory string
	var release []byte
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal("invalid tar")
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag != tar.TypeReg || name != opkgDB && name != releasePath && !strings.HasPrefix(name, "etc/opkg/keys/") {
			continue
		}
		if h.Size <= 0 || h.Size > 4<<20 {
			t.Fatal("invalid metadata")
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal("truncated metadata")
		}
		switch name {
		case opkgDB:
			inventory = string(b)
		case releasePath:
			release = b
		default:
			keys = append(keys, sum(b))
			keyFiles[name] = b
		}
	}
	if _, err := io.Copy(io.Discard, body); err != nil || body.N == 0 || hex.EncodeToString(hsh.Sum(nil)) != p.release.RootSHA256 {
		t.Fatal("unrecognized rootfs bytes")
	}
	slices.Sort(keys)
	if !slices.Equal(keys, p.release.GuestKeySHA256[:]) || sum([]byte(inventory)) != p.release.InitialDBSHA256 {
		t.Fatal("guest keyset or opkg database changed")
	}
	// Reuse only literal, preselected file names. Exercise the local
	// operator's live key-ID/byte checks against this offline snapshot.
	dirName, disk := guestDiskFixture24(t)
	check24(t, os.MkdirAll(filepath.Join(dirName, opkgKeyDir), 0755))
	for _, id := range []string{"a56f16274c6d486b", rubyKeyID, "e767f93a0951ff45"} {
		dst := filepath.Join(dirName, opkgKeyDir, id)
		check24(t, os.WriteFile(dst, keyFiles[opkgKeyDir+id], 0600))
		check24(t, os.Chmod(dst, 0644))
	}
	if _, err := disk.keys24(t.Context(), p.release.GuestKeySHA256); err != nil {
		t.Fatal("operator key capture rejected pinned archive")
	}
	rec, err := parseFiles(map[string][]byte{releasePath: release, opkgDB: []byte(inventory)}, p.guest)
	if err != nil || len(rec) != 1041 {
		t.Fatal("guest profile mismatch")
	}
	if p.trusted(Approvals{}) {
		t.Fatal("metadata does not authorize installation")
	}
}

// Test the actual operator's import and immutable, digest-pinned readback
// without opening any guest, executing package scripts or authorizing install.
func TestGuestRuby24OfficialMedia(t *testing.T) {
	dir := os.Getenv("FNOS_RUBY24_IPKS")
	if dir == "" {
		t.Skip("no offline 24.10.8 IPK set supplied")
	}
	if !filepath.IsAbs(dir) {
		t.Fatal("expected an absolute local IPK path")
	}
	cache := downloads.New(t.TempDir())
	// Keep the plugin and core slots inert. Only the eleven Ruby records
	// below are real bytes; the original synthetic approvals must no longer
	// match the changed release. No guest adapter is invoked.
	fixture := newProvisioning(t)
	p := pinned24()
	if p.trusted(Approvals{}) {
		t.Fatal("Ruby files must never grant installation rights")
	}
	for i, a := range downloads.Ruby24Packages() {
		t.Run(a.Name, func(t *testing.T) {
			path := filepath.Join(dir, filepath.Base(a.URL))
			fi, err := os.Lstat(path)
			if err != nil || !fi.Mode().IsRegular() || fi.Size() != a.Size {
				t.Fatal("missing or unrecognized binary")
			}
			f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal("cannot open official file")
			}
			defer f.Close()
			st, err := f.Stat()
			if err != nil || !os.SameFile(fi, st) {
				t.Fatal("file changed")
			}
			if _, err = cache.Import(t.Context(), a.ID, a.SHA256, f); err != nil {
				t.Fatal("pinned import failed", err)
			}
			b, err := cache.ReadPinnedIPK(t.Context(), a.ID)
			if err != nil {
				t.Fatal("pinned readback failed", err)
			}
			want := p.release.Packages[i]
			if sum([]byte(b)) != want.SHA256 || int64(len(b)) != want.Size {
				t.Fatal("wrong pin")
			}
			fixture.p.release.Packages[i] = want
			fixture.bytes[a.ID] = b
		})
	}
	if _, err := media(t.Context(), fixture.p, func(_ context.Context, id string) (string, error) {
		return fixture.bytes[id], nil
	}, fixture.core); err != nil {
		t.Fatal("real Ruby control set rejected", err)
	}
	if fixture.p.trusted(fixture.approvals) {
		t.Fatal("old fixture approval accepted after package replacement")
	}
	report, err := cache.ScanRuby24(t.Context())
	if err != nil || report.IndexSHA != p.release.IndexSHA256 || len(report.Files) != 11 {
		t.Fatal("incomplete cache report")
	}
	for _, row := range report.Files {
		if row.State != "matched" {
			t.Fatal("wrong cache status", row.ID)
		}
	}
}
