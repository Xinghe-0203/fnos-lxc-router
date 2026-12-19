package downloads

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
)

func TestVerifyPinnedCache(t *testing.T) {
	for _, tc := range []struct {
		kind, format, structure string
		data                    []byte
	}{
		{"package", "ipk", "", bytes.Repeat([]byte("synthetic"), 32000)},
		{"package", "apk", "", []byte("opaque guest package")},
		{"rootfs", "tar.gz", "rootfs", gz(rootTar(t, rootFixture()...))},
		{"image", "img.gz", "image", gz(disk())},
	} {
		t.Run(tc.format, func(t *testing.T) {
			m := New(t.TempDir())
			m.client = nil // A fetch fallback would panic.
			a := Artifact{ID: "fixture", Kind: tc.kind, Format: tc.format, URL: "https://fixture.invalid/unused", Size: int64(len(tc.data)), SHA256: digest(tc.data)}
			m.items = []Artifact{a}
			path := m.path(a, a.SHA256)
			if _, err := m.Verify(t.Context(), a.ID); !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			entryCount(t, m.dir, 0)
			for _, good := range []bool{true, false} {
				content := bytes.Clone(tc.data)
				if !good {
					content[0] ^= 1
				}
				if err := os.WriteFile(path, content, 0600); err != nil {
					t.Fatal(err)
				}
				if !m.Catalog()[0].Cached {
					t.Fatal("catalog unexpectedly checked the digest")
				}
				result, err := m.Verify(t.Context(), a.ID)
				if good {
					if err != nil || result != (Verification{ID: a.ID, Size: a.Size, SHA256: a.SHA256, Structure: tc.structure}) {
						t.Fatal(result, err)
					}
				} else if !errors.Is(err, ErrChecksum) || result != (Verification{}) {
					t.Fatal(result, err)
				}
				if after, err := os.ReadFile(path); err != nil || !bytes.Equal(content, after) {
					t.Fatal("verification changed cached bytes", err)
				}
				entryCount(t, m.dir, 1)
			}
		})
	}
}

func TestVerifyRejectsBadStructureAndOverlap(t *testing.T) {
	m := New(t.TempDir())
	m.client = nil
	for _, id := range []string{"unknown", "../outside", "local-rootfs-x86-64", "local-raw-x86-64"} {
		if _, err := m.Verify(t.Context(), id); !errors.Is(err, ErrUnknown) {
			t.Fatal(id, err)
		}
	}
	data := gz([]byte("invalid format with matching pin"))
	for _, id := range []string{"openwrt-rootfs-x86-64", "istoreos-x86-64"} {
		a, _ := m.find(id)
		a.Size = int64(len(data))
		a.SHA256 = digest(data)
		for i := range m.items {
			if m.items[i].ID == id {
				m.items[i] = a
			}
		}
		path := m.path(a, a.SHA256)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if result, err := m.Verify(t.Context(), id); err == nil || result != (Verification{}) {
			t.Fatal("invalid shape passed", result)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("not-present", path); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Verify(t.Context(), id); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatal("cache symlink followed", err)
		}
	}
	const id = "openclash-ipk"
	if _, err := m.begin(id); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Verify(t.Context(), id); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	m.end(id)
	m.verifyMu.Lock()
	if _, err := m.Verify(t.Context(), id); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	m.verifyMu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := m.Verify(ctx, id); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := m.Verify(t.Context(), id); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("slot leaked", err)
	}
}
