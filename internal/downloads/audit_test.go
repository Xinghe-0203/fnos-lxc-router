package downloads

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCanceledCacheHitDoesNotReportSuccess(t *testing.T) {
	image := gz(disk())
	m := fixture(t, image, func(w http.ResponseWriter, r *http.Request) { t.Error("cache hit triggered network") })
	if _, err := m.Import(context.Background(), "test", "", bytes.NewReader(image)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if path, err := m.Download(ctx, "test", func(int64, int64) { cancel() }); path != "" || !errors.Is(err, context.Canceled) {
		t.Fatal(path, err)
	}
	if _, err := m.OpenRootFS(ctx, "test"); !errors.Is(err, ErrRootFS) {
		t.Fatal(err)
	}
	if err := m.Extract(ctx, "test", io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := m.Path("test"); err != nil {
		t.Fatal(err)
	}
}

func TestUnexpectedCacheTypeNeverTriggersFetchOrDirectoryRemoval(t *testing.T) {
	m := fixture(t, []byte("abc"), func(http.ResponseWriter, *http.Request) { t.Error("unexpected download") })
	a := m.items[0]
	path := m.path(a, a.SHA256)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Download(context.Background(), "test", nil); err == nil {
		t.Fatal("unexpected directory accepted")
	}
	if err := m.Remove("test"); err == nil {
		t.Fatal("directory removed")
	}
	if s, err := os.Stat(path); err != nil || !s.IsDir() {
		t.Fatal(err)
	}
}

func TestCacheDirectorySymlinkRejected(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "cache")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	m := New(link)
	if _, err := m.Import(context.Background(), "local-raw-x86-64", digest(disk()), bytes.NewReader(disk())); err == nil {
		t.Fatal("followed cache directory symlink")
	}
	entryCount(t, target, 0)
}

func TestVerifiedReimportRepairsMalformedPointer(t *testing.T) {
	m := New(t.TempDir())
	a, _ := m.find("local-raw-x86-64")
	if err := os.WriteFile(m.index(a), []byte("../../other"), 0600); err != nil {
		t.Fatal(err)
	}
	b := disk()
	ctx := context.Background()
	if _, err := m.Import(ctx, a.ID, digest(b), bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Path(a.ID); err != nil {
		t.Fatal(err)
	}
	overlap := disk()
	copy(overlap[462:478], overlap[446:462])
	if _, err := m.Import(ctx, a.ID, digest(overlap), bytes.NewReader(overlap)); !errors.Is(err, ErrFormat) {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := m.Extract(ctx, a.ID, &out); err != nil || !bytes.Equal(out.Bytes(), b) {
		t.Fatal("lost previous valid image", err)
	}
	entryCount(t, m.dir, 2)
}

type delayedReader struct{ calls int }

func (r *delayedReader) Read(p []byte) (int, error) {
	r.calls++
	if r.calls == 0 {
		return copy(p, "abc"), io.EOF
	}
	return 0, nil
}

func TestBoundedEmptyReads(t *testing.T) {
	var dst bytes.Buffer
	n, err := copyLimited(context.Background(), &dst, &delayedReader{calls: -3}, 3, nil)
	if n != 3 || err != nil || dst.String() != "abc" {
		t.Fatal(n, err)
	}
	if _, err := copyLimited(context.Background(), io.Discard, &delayedReader{}, 3, nil); !errors.Is(err, io.ErrNoProgress) {
		t.Fatal(err)
	}
}

func TestRedirectRejectsConfusedAssetPaths(t *testing.T) {
	const host = "https://release-assets.githubusercontent.com/"
	const base = host + "github-production-release-asset/"
	req := func(s string) *http.Request { return httptest.NewRequest(http.MethodGet, s, nil) }
	origin := req("https://github.com/vernesong/OpenClash/releases/download/v0.48.002/luci-app-openclash-0.48.002.apk")
	valid := req(base + "189256120/abcd-456?sig=example")
	if err := redirect(valid, []*http.Request{origin}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{base + "189256120/../file", base + "189256120/a%2fb", base + "189256120/asset#fragment", base + "notanumber/file", base + "99999/asset", strings.Replace(base, "https://", "https://user@", 1) + "189256120/file"} {
		if redirect(req(bad), []*http.Request{origin}) == nil {
			t.Fatal("accepted", bad)
		}
	}
	if redirect(valid, []*http.Request{req("https://github.com/unrelated")}) == nil {
		t.Fatal("wrong source")
	}
}
