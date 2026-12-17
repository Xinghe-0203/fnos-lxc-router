package downloads

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func inventoryFiles(t *testing.T) (*Manager, string, [3]string) {
	t.Helper()
	m := New(t.TempDir())
	root := gz(rootTar(t, rootFixture()...))
	sha := digest(root)
	pk := []byte("fixed synthetic plugin; never parsed or executed")
	for i, a := range m.items {
		if a.ID == "openclash-ipk" {
			m.items[i].SHA256 = digest(pk)
			m.items[i].Size = int64(len(pk))
		}
	}
	rt, err := m.Import(t.Context(), "local-rootfs-x86-64", sha, bytes.NewReader(root))
	if err != nil {
		t.Fatal(err)
	}
	path, err := m.Import(t.Context(), "openclash-ipk", "", bytes.NewReader(pk))
	if err != nil {
		t.Fatal(err)
	}
	return m, sha, [3]string{filepath.Join(m.dir, "local-rootfs-x86-64.current"), rt, path}
}

func TestInspectOpenClashPairGuard(t *testing.T) {
	m, sha, _ := inventoryFiles(t)
	called := false
	err := m.InspectOpenClash(t.Context(), sha, "openclash-ipk", func(root, plugin io.Reader) error {
		called = true
		for _, id := range []string{"local-rootfs-x86-64", "openclash-ipk"} {
			if err := m.Remove(id); !errors.Is(err, ErrBusy) {
				t.Fatalf("not guarded: %s", id)
			}
			if _, err := m.Import(t.Context(), id, "", strings.NewReader("untrusted")); !errors.Is(err, ErrBusy) {
				t.Fatal("import permitted")
			}
		}
		if _, err := m.Verify(t.Context(), "openclash-apk"); !errors.Is(err, ErrBusy) {
			t.Fatal("scan not bounded")
		}
		if err := m.InspectOpenClash(t.Context(), sha, "openclash-ipk", func(io.Reader, io.Reader) error { return nil }); !errors.Is(err, ErrBusy) {
			t.Fatal("second scan allowed")
		}
		a, e1 := io.ReadAll(root)
		b, e2 := io.ReadAll(plugin)
		if e1 != nil || e2 != nil || digest(a) != sha || !bytes.HasPrefix(b, []byte("fixed synthetic")) {
			t.Fatal("wrong pair")
		}
		return nil
	})
	if !called || err != nil {
		t.Fatal("no verified pair", err)
	}
	visit := func(io.Reader, io.Reader) error { return io.ErrUnexpectedEOF }
	if err := m.InspectOpenClash(t.Context(), sha, "openclash-ipk", visit); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("failed callback ignored", err)
	}
	for _, wrong := range []string{"local-rootfs-x86-64", "../../etc/passwd", "x", "owrt24-ruby"} {
		if err := m.InspectOpenClash(t.Context(), sha, wrong, visit); !errors.Is(err, ErrUnknown) {
			t.Fatal("non-plugin source", err)
		}
	}
	if err := m.InspectOpenClash(t.Context(), "../"+sha, "openclash-ipk", visit); !errors.Is(err, ErrUnknown) {
		t.Fatal("non-canonical digest", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	err = m.InspectOpenClash(ctx, sha, "openclash-ipk", func(io.Reader, io.Reader) error { cancel(); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatal("late cancellation not seen", err)
	}
	for _, id := range []string{"openclash-ipk", "local-rootfs-x86-64"} {
		if _, err := m.begin(id); err != nil {
			t.Fatal(err)
		}
		if err := m.InspectOpenClash(t.Context(), sha, "openclash-ipk", visit); !errors.Is(err, ErrBusy) {
			t.Fatal("ignored in-progress mutation")
		}
		m.end(id)
		if err := m.Remove(id); err != nil {
			t.Fatal("slot not released", err)
		}
	}
}

func TestInspectOpenClashRejectChanges(t *testing.T) {
	for _, key := range []string{"replace-pointer", "replace-root", "replace-plugin", "modify-pointer", "modify-root", "modify-plugin", "alias", "cache-dir", "link"} {
		t.Run(key, func(t *testing.T) {
			m, sha, files := inventoryFiles(t)
			err := m.InspectOpenClash(t.Context(), sha, "openclash-ipk", func(root, plugin io.Reader) error {
				path := files[0]
				if strings.HasSuffix(key, "root") {
					path = files[1]
				}
				if strings.HasSuffix(key, "plugin") {
					path = files[2]
				}
				data, e := os.ReadFile(path)
				if e != nil {
					t.Fatal(e)
				}
				switch {
				case strings.HasPrefix(key, "replace-"):
					if e := os.Rename(path, path+".old"); e != nil {
						t.Fatal(e)
					}
					if e := os.WriteFile(path, data, 0600); e != nil {
						t.Fatal(e)
					}
				case strings.HasPrefix(key, "modify-"):
					data[0] ^= 1
					if e := os.WriteFile(path, data, 0600); e != nil {
						t.Fatal(e)
					}
				case key == "alias":
					if e := os.Link(files[1], files[1]+".extra"); e != nil {
						t.Fatal(e)
					}
				case key == "link":
					if e := os.Rename(files[2], files[2]+".old"); e != nil {
						t.Fatal(e)
					}
					if e := os.Symlink(files[2]+".old", files[2]); e != nil {
						t.Fatal(e)
					}
				case key == "cache-dir":
					parent := t.TempDir()
					if e := os.Rename(m.dir, filepath.Join(parent, "moved")); e != nil {
						t.Fatal(e)
					}
				}
				return nil
			})
			if !errors.Is(err, ErrPairChanged) {
				t.Fatalf("published after %s: %v", key, err)
			}
		})
	}
}

func TestInspectOpenClashRejectBadPluginBeforeReadingRoot(t *testing.T) {
	m, sha, files := inventoryFiles(t)
	bad, err := os.ReadFile(files[2])
	if err != nil {
		t.Fatal(err)
	}
	bad[0] ^= 1
	if err := os.WriteFile(files[2], bad, 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.InspectOpenClash(t.Context(), sha, "openclash-ipk", func(io.Reader, io.Reader) error {
		t.Fatal("forged plugin reached reader")
		return nil
	}); !errors.Is(err, ErrChecksum) {
		t.Fatal(err)
	}
}
