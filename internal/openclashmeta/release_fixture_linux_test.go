package openclashmeta

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
		}
	}
	if _, err := io.Copy(io.Discard, body); err != nil || body.N == 0 || hex.EncodeToString(hsh.Sum(nil)) != p.release.RootSHA256 {
		t.Fatal("unrecognized rootfs bytes")
	}
	slices.Sort(keys)
	if !slices.Equal(keys, p.release.GuestKeySHA256[:]) || sum([]byte(inventory)) != p.release.InitialDBSHA256 {
		t.Fatal("guest keyset or opkg database changed")
	}
	rec, err := parseFiles(map[string][]byte{releasePath: release, opkgDB: []byte(inventory)}, p.guest)
	if err != nil || len(rec) != 1041 {
		t.Fatal("guest profile mismatch")
	}
	if p.trusted(Approvals{}) {
		t.Fatal("metadata does not authorize installation")
	}
}
