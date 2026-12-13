package downloads

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func disk() []byte {
	b := make([]byte, 2048)
	b[446], b[450], b[510], b[511] = 0x80, 0x83, 0x55, 0xaa
	binary.LittleEndian.PutUint32(b[454:], 1)
	binary.LittleEndian.PutUint32(b[458:], 3)
	return b
}

func gz(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

func fixture(t *testing.T, content []byte, handler http.HandlerFunc) *Manager {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	m := New(t.TempDir())
	m.client.Transport = server.Client().Transport
	m.items = []Artifact{{ID: "test", Kind: "image", Format: "img.gz", URL: server.URL + "/test.img.gz", Size: int64(len(content)), SHA256: digest(content)}}
	return m
}

func entryCount(t *testing.T, dir string, want int) {
	t.Helper()
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != want {
		t.Fatalf("cache: %v (%v); want %d entries", files, err, want)
	}
}

func TestStaticCatalog(t *testing.T) {
	root := t.TempDir()
	m := New(filepath.Join(root, "downloads"))
	ids := make(map[string]bool)
	cat := m.Catalog()
	for _, a := range cat {
		if ids[a.ID] || a.Cached || a.ID == "" {
			t.Fatalf("bad slot: %+v", a)
		}
		ids[a.ID] = true
		if a.URL == "" {
			if a.SHA256 != "" || a.Size != 0 || (a.Kind != "image" && a.Kind != "rootfs") {
				t.Fatalf("untrusted slot mislabelled: %+v", a)
			}
			continue
		}
		if !validPin(a.SHA256) || a.Size <= 0 || a.Size > a.limit() {
			t.Fatalf("bad release: %+v", a)
		}
		if !strings.HasPrefix(a.URL, "https://fw.koolcenter.com/iStoreOS/x86_64/istoreos-") &&
			!strings.HasPrefix(a.URL, "https://downloads.openwrt.org/releases/") &&
			!strings.HasPrefix(a.URL, "https://github.com/vernesong/OpenClash/releases/download/v") {
			t.Fatal(a.URL)
		}
		if !strings.Contains(a.URL, a.Version) || !strings.HasSuffix(a.URL, "."+a.Format) {
			t.Fatal(a.URL)
		}
	}
	cat[0].URL = "https://example.invalid"
	if m.Catalog()[0].URL == cat[0].URL {
		t.Fatal("catalog exposed mutable release")
	}
	if _, err := m.Download(context.Background(), "../../x", nil); !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
	if _, err := m.Download(context.Background(), "local-x86-64", nil); !errors.Is(err, ErrOffline) {
		t.Fatal(err)
	}
	entryCount(t, root, 0)
}

func TestPinnedDownloadReuseAndRepair(t *testing.T) {
	ctx := context.Background()
	image := gz(disk())
	var calls atomic.Int32
	m := fixture(t, image, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Accept-Encoding") != "identity" {
			t.Error("implicit decompression")
		}
		w.Write(image)
	})
	var last int64
	path, err := m.Download(ctx, "test", func(done, total int64) {
		if done <= last || total != int64(len(image)) || m.Catalog()[0].Cached {
			t.Error("invalid progress or early publication")
		}
		last = done
		if !errors.Is(m.Remove("test"), ErrBusy) {
			t.Error("concurrent deletion")
		}
		if _, err := m.Download(ctx, "test", nil); !errors.Is(err, ErrBusy) {
			t.Error("duplicate fetch")
		}
	})
	if err != nil || last != int64(len(image)) || !m.Catalog()[0].Cached {
		t.Fatal(err, last)
	}
	if s, err := os.Stat(path); err != nil || s.Mode().Perm() != 0600 {
		t.Fatal(s, err)
	}
	if _, err := m.Download(ctx, "test", nil); err != nil || calls.Load() != 1 {
		t.Fatal("cache missed", err)
	}
	var out bytes.Buffer
	if err := m.Extract(ctx, "test", &out); err != nil || !bytes.Equal(out.Bytes(), disk()) {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, len(image)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Path("test"); !errors.Is(err, ErrChecksum) {
		t.Fatal(err)
	}
	out.Reset()
	if err := m.Extract(ctx, "test", &out); !errors.Is(err, ErrChecksum) || out.Len() != 0 {
		t.Fatal("unverified bytes escaped", err)
	}
	if _, err := m.Download(ctx, "test", nil); err != nil || calls.Load() != 2 {
		t.Fatal("repair failed", err)
	}
	if err := m.Remove("test"); err != nil {
		t.Fatal(err)
	}
	entryCount(t, m.dir, 0)
}

func TestFailedTransfers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		chunked bool
		want    error
	}{
		{"redirect", 302, "", false, nil}, {"not-found", 404, "oops", false, nil},
		{"wrong-length", 200, "short", false, ErrSize}, {"too-long", 200, "oversized", true, ErrSize},
		{"truncated", 200, "fo", true, ErrSize}, {"checksum", 200, "bad", false, ErrChecksum},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := fixture(t, []byte("foo"), func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/test.img.gz" {
					t.Error("unexpected redirect")
				}
				w.Header().Set("Location", "/other")
				w.WriteHeader(tc.status)
				if tc.chunked {
					w.(http.Flusher).Flush()
				}
				io.WriteString(w, tc.body)
			})
			if _, err := m.Download(context.Background(), "test", nil); err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
			entryCount(t, m.dir, 0)
		})
	}
}

func TestCancellationStopsBodyAndReleasesSlot(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := fixture(t, []byte("abc"), func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "a")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	if _, err := m.Download(ctx, "test", func(int64, int64) { cancel() }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	entryCount(t, m.dir, 0)
	if err := m.Remove("test"); err != nil {
		t.Fatal(err)
	}
}

func TestOfflineReplacement(t *testing.T) {
	ctx := context.Background()
	for _, id := range []string{"local-raw-x86-64", "local-x86-64"} {
		t.Run(id, func(t *testing.T) {
			m := New(t.TempDir())
			raw := disk()
			b := raw
			if id == "local-x86-64" {
				b = gz(raw)
			}
			for _, pin := range []string{"", "xyz", digest(nil)} {
				if _, err := m.Import(ctx, id, pin, bytes.NewReader(b)); !errors.Is(err, ErrChecksum) {
					t.Fatal(err)
				}
			}
			entryCount(t, m.dir, 0)
			path, err := m.Import(ctx, id, strings.ToUpper(digest(b)), bytes.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			bad := b[:len(b)-1]
			if _, err := m.Import(ctx, id, digest(bad), bytes.NewReader(bad)); err == nil {
				t.Error("accepted truncated image")
			}
			if _, err := m.Import(ctx, id, digest(b), bytes.NewReader(bad)); !errors.Is(err, ErrChecksum) {
				t.Error(err)
			}
			m = New(m.dir)
			if got, err := m.Path(id); err != nil || got != path {
				t.Fatal("good cache lost", got, err)
			}
			var out bytes.Buffer
			if err := m.Extract(ctx, id, &out); err != nil || !bytes.Equal(raw, out.Bytes()) {
				t.Fatal(err)
			}
			newData := disk()
			newData[1000] = 0x20
			if id == "local-x86-64" {
				newData = gz(newData)
			}
			if _, err := m.Import(ctx, id, digest(newData), bytes.NewReader(newData)); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("old cache not retired", err)
			}
			entryCount(t, m.dir, 2)
			if err := m.Remove(id); err != nil {
				t.Fatal(err)
			}
			entryCount(t, m.dir, 0)
		})
	}
}

func TestPackageNotImageAndNoPinOverride(t *testing.T) {
	ctx := context.Background()
	m := New(t.TempDir())
	m.items = []Artifact{{ID: "plugin", Kind: "package", Format: "ipk", URL: "https://github.com/release", SHA256: digest([]byte("yes")), Size: 3}}
	if _, err := m.Import(ctx, "plugin", digest([]byte("bad")), strings.NewReader("bad")); !errors.Is(err, ErrChecksum) {
		t.Fatal(err)
	}
	if _, err := m.Import(ctx, "plugin", "", strings.NewReader("yes")); err != nil {
		t.Fatal(err)
	}
	if err := m.Extract(ctx, "plugin", io.Discard); !errors.Is(err, ErrFormat) {
		t.Fatal(err)
	}
}

func TestBoundedUnpack(t *testing.T) {
	gpt := disk()
	gpt[450] = 0xee
	overrun := append(disk(), make([]byte, 512)...)
	for _, tc := range []struct {
		name  string
		b     []byte
		limit int64
	}{
		{"gpt", gz(gpt), 2048}, {"no-partition", gz(make([]byte, 2048)), 2048},
		{"length", gz(disk()[:1024]), 2048}, {"partition-too-big", gz(disk()), 1024},
		{"gzip-expansion", gz(overrun), 2048}, {"multi-member", append(gz(disk()), gz(disk())...), 4096},
		{"garbage", append(gz(disk()), 0), 2048},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := unpack(context.Background(), Artifact{Format: "img.gz"}, bytes.NewReader(tc.b), &out, tc.limit)
			if err == nil || int64(out.Len()) > tc.limit {
				t.Fatal(err, out.Len())
			}
		})
	}
}

func TestRedirectAllowlist(t *testing.T) {
	req := func(s string) *http.Request { return httptest.NewRequest("GET", s, nil) }
	origin := req("https://github.com/vernesong/OpenClash/releases/download/v0.48.002/x.ipk")
	good := "https://release-assets.githubusercontent.com/github-production-release-asset/189256120/asset"
	if err := redirect(req(good), []*http.Request{origin}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"https://127.0.0.1/x", strings.Replace(good, "https", "http", 1), strings.Replace(good, ".com/", ".com.evil/", 1), strings.Replace(good, ".com/", ".com:8080/", 1)} {
		if redirect(req(target), []*http.Request{origin}) == nil {
			t.Fatal(target)
		}
	}
	if redirect(req(good), []*http.Request{req("https://fw.koolcenter.com/")}) == nil || redirect(req(good), []*http.Request{origin, req(good)}) == nil {
		t.Fatal("accepted unexpected redirect")
	}
}

func TestRejectTamperedCache(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "untouched")
	if err := os.WriteFile(target, disk(), 0600); err != nil {
		t.Fatal(err)
	}
	m := New(dir)
	a, _ := m.find("local-raw-x86-64")
	if err := os.WriteFile(m.index(a), []byte("../untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.Remove(a.ID); !errors.Is(err, ErrChecksum) {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.index(a), []byte(digest(disk())), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, m.path(a, digest(disk()))); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Path(a.ID); err == nil {
		t.Fatal("followed a symlink")
	}
	if err := m.Remove(a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal(err)
	}
}

func TestRootFSCacheOnly(t *testing.T) {
	ctx := context.Background()
	const id = "local-rootfs-x86-64"
	m := New(t.TempDir())
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	if err := tw.WriteHeader(&tar.Header{Name: "./etc/openwrt_release", Mode: 0644, Size: 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	data := gz(archive.Bytes())
	for _, pin := range []string{"", digest(nil)} {
		if _, err := m.Import(ctx, id, pin, bytes.NewReader(data)); !errors.Is(err, ErrChecksum) {
			t.Fatal(err)
		}
	}
	if _, err := m.Import(ctx, id, digest(disk()), bytes.NewReader(disk())); !errors.Is(err, ErrRootFS) {
		t.Fatal(err)
	}
	if _, err := m.OpenRootFS(ctx, "istoreos-x86-64"); !errors.Is(err, ErrRootFS) {
		t.Fatal(err)
	}
	if _, err := m.OpenRootFS(ctx, "openclash-ipk"); !errors.Is(err, ErrRootFS) {
		t.Fatal(err)
	}
	if _, err := m.Import(ctx, "openwrt-rootfs-x86-64", digest(data), bytes.NewReader(data)); !errors.Is(err, ErrChecksum) {
		t.Fatal(err)
	}
	entryCount(t, m.dir, 0)
	path, err := m.Import(ctx, id, digest(data), bytes.NewReader(data))
	if err != nil || !strings.HasSuffix(path, ".tar.gz") {
		t.Fatal(path, err)
	}
	entryCount(t, m.dir, 2) // digest pointer + original archive, no extracted tree
	if err := m.Extract(ctx, id, io.Discard); !errors.Is(err, ErrFormat) {
		t.Fatal(err)
	}
	f, err := m.OpenRootFS(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := m.Remove(id); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("lost verified descriptor", err)
	}
	entryCount(t, m.dir, 0)
}
