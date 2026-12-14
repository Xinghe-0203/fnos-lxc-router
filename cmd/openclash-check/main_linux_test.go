package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/openclashmeta"
)

const (
	pin24 = "bc958805ed17536399d07f9297b1dcdbf13d3b7c94744d42e791e3f4684008df"
	pin25 = "2887079195931992968a1588d7f09f236a78d33fad6ec33452aae194c630c6ec"
)

func options(dir, pin string) []string {
	return []string{"--cache-dir", dir, "--rootfs-sha256", pin}
}

type rejectHTTP struct{ t *testing.T }

func (guard rejectHTTP) RoundTrip(*http.Request) (*http.Response, error) {
	guard.t.Error("unexpected HTTP request during offline inspection")
	return nil, context.Canceled
}

func blockHTTP(t *testing.T) {
	old := http.DefaultTransport
	http.DefaultTransport = rejectHTTP{t}
	t.Cleanup(func() { http.DefaultTransport = old })
}

func TestCommandInputs(t *testing.T) {
	blockHTTP(t)
	dir := filepath.Join(t.TempDir(), "must-not-create")
	for _, args := range [][]string{nil, {"--cache-dir", dir}, {"--rootfs-sha256", pin24, "--rootfs-sha256", pin25}, options("relative", pin24), options("https://example.invalid", pin24)} {
		var out, diag bytes.Buffer
		if run(t.Context(), args, &out, &diag) != 2 || out.Len() != 0 || strings.Contains(diag.String(), dir) {
			t.Fatal("invalid command line not rejected cleanly")
		}
	}
	for _, pin := range []string{"secret-not-a-pin", strings.Repeat("0", 64), strings.ToUpper(pin24), pin25} {
		var out, diag bytes.Buffer
		if run(t.Context(), options(dir, pin), &out, &diag) != 1 || out.Len() != 0 || strings.Contains(diag.String(), dir) || strings.Contains(diag.String(), pin) {
			t.Fatal("bad cache or pin exposed")
		}
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("created missing cache")
	}
	if run(t.Context(), []string{"--help"}, io.Discard, io.Discard) != 0 {
		t.Fatal("usage failed")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if run(ctx, options(dir, pin24), io.Discard, io.Discard) != 1 {
		t.Fatal("ignored cancellation")
	}
}

// Compare directory and entry metadata, excluding atime (ordinary reads may
// update it). A replaced file with identical contents must not go unnoticed.
type snapshot struct {
	inode             uint64
	mode              os.FileMode
	size              int64
	modified, changed syscall.Timespec
}

func snapshotOf(t *testing.T, dir string) map[string]snapshot {
	t.Helper()
	all := map[string]snapshot{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"."}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	for _, name := range names {
		st, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		s := st.Sys().(*syscall.Stat_t)
		all[name] = snapshot{s.Ino, st.Mode(), st.Size(), s.Mtim, s.Ctim}
	}
	return all
}

func TestNoCacheRepair(t *testing.T) {
	blockHTTP(t)
	for _, tc := range []string{"malformed", "missing", "corrupt", "symlink"} {
		t.Run(tc, func(t *testing.T) {
			dir := filepath.Clean(t.TempDir())
			index := filepath.Join(dir, "local-rootfs-x86-64.current")
			blob := filepath.Join(dir, "local-rootfs-x86-64-"+pin24+".tar.gz")
			content := pin24
			if tc == "malformed" {
				content += "\n"
			}
			if err := os.WriteFile(index, []byte(content), 0400); err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "corrupt":
				if err := os.WriteFile(blob, []byte("damaged"), 0400); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(index, blob); err != nil {
					t.Fatal(err)
				}
			}
			before := snapshotOf(t, dir)
			var out bytes.Buffer
			if run(t.Context(), options(dir, pin24), &out, io.Discard) != 1 || out.Len() != 0 {
				t.Fatal("bad cache produced report")
			}
			if !reflect.DeepEqual(before, snapshotOf(t, dir)) {
				t.Fatal("changed cache")
			}
		})
	}
}

// Optional end-to-end check. The environment variable names an independently
// prepared lab directory; this test never downloads or writes either cache.
func TestPinnedOfflineCopies(t *testing.T) {
	blockHTTP(t)
	base := os.Getenv("FNOS_OPENCLASH_FIXTURES")
	if base == "" {
		t.Skip("no offline copies supplied")
	}
	for _, tc := range []struct {
		id, pin, manager, format, arch, kernel string
		count, deps                            int
	}{
		{"24", pin24, "opkg", "ipk", "all", "6.6.144~", 1041, 10},
		{"25", pin25, "apk", "apk", "noarch", "6.12.112~", 1065, 11},
	} {
		t.Run(tc.id, func(t *testing.T) {
			dir := filepath.Join(base, tc.id, "downloads")
			before := snapshotOf(t, dir)
			var out, diag bytes.Buffer
			if code := run(t.Context(), options(dir, tc.pin), &out, &diag); code != 3 || diag.Len() != 0 {
				t.Fatalf("expected missing records, got %d: %s", code, diag.String())
			}
			if !reflect.DeepEqual(before, snapshotOf(t, dir)) {
				t.Fatal("cache modified")
			}
			if strings.Contains(out.String(), dir) {
				t.Fatal("path leaked")
			}
			var report openclashmeta.Report
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if tc.manager == "apk" {
				if report.GuestAPK == nil || report.GuestAPK.KeyCount != 3 || report.GuestAPK.Status != "no-matching-guest-key" || report.GuestAPK.SignerID != "6106a7dc78ca3a7f9de126f4b12ecc77" ||
					!slices.Contains(report.NotChecked, "publisher-signature") {
					t.Fatal("guest key evidence missing or inappropriate trust assertion")
				}
			} else if report.GuestAPK != nil {
				t.Fatal("IPK cannot inherit APK key status")
			}
			missing := []string{"ruby", "ruby-yaml"}
			if report.Scope != "offline-inventory-only" || report.RootSHA != tc.pin || report.Manager != tc.manager ||
				report.GuestArch != "x86_64" || !strings.HasPrefix(report.GuestKernel, tc.kernel) || report.Records != tc.count ||
				report.Plugin.Version != "0.48.002" || report.Plugin.Format != tc.format || report.Plugin.Arch != tc.arch ||
				len(report.Plugin.Depends) != tc.deps || !slices.Equal(report.MissingDeclared, missing) || !slices.Equal(report.MissingFirewall4, missing) ||
				report.OpenClashRecord || report.MihomoRecord || !slices.Contains(report.NotChecked, "host-kernel-capabilities") || !slices.Contains(report.NotChecked, "service-state") {
				t.Fatalf("unexpected inventory: %+v", report)
			}
		})
	}
}
