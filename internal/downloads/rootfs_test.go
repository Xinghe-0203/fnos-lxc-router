package downloads

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

type rootFile struct {
	tar.Header
	body string
}

func rootFixture() []rootFile {
	// Inert shape fixtures only: synthetic ELF headers, no code.
	elf := "\x7fELF\x02\x01\x01" + strings.Repeat("\x00", 9) + "\x03\x00\x3e\x00" + strings.Repeat("\x00", 44)
	return []rootFile{
		{tar.Header{Name: "./etc/openwrt_release", Mode: 0644}, "DISTRIB_ID='OpenWrt'\nDISTRIB_ARCH='x86_64'\nDISTRIB_TARGET='x86/64'\n"},
		{tar.Header{Name: "./sbin/init", Mode: 0755}, elf},
		{tar.Header{Name: "./bin/busybox", Mode: 0755}, elf},
		{tar.Header{Name: "./bin/sh", Typeflag: tar.TypeSymlink, Linkname: "busybox"}, ""},
	}
}

func rootTar(t *testing.T, files ...rootFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, file := range files {
		file.Size = int64(len(file.body))
		if err := tw.WriteHeader(&file.Header); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, file.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRootFSGuestLinksAndMetadata(t *testing.T) {
	files := rootFixture()
	files[0].body = strings.Replace(files[0].body, "OpenWrt", "iStoreOS", 1)
	files = append(files,
		rootFile{tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0755}, ""},
		rootFile{tar.Header{Name: "lib/network/wwan/0421:03a7", Mode: 0644}, "usb"},
		rootFile{tar.Header{Name: "bin/", Typeflag: tar.TypeDir, Mode: 0755}, ""},
		rootFile{tar.Header{Name: "etc/mtab", Typeflag: tar.TypeSymlink, Linkname: "/proc/mounts"}, ""},
		rootFile{tar.Header{Name: "./etc/os-release", Typeflag: tar.TypeSymlink, Linkname: "../usr/lib/os-release"}, ""},
		rootFile{tar.Header{Name: "usr/lib/os-release", Mode: 0644}, "NAME=iStoreOS"},
		rootFile{tar.Header{Name: "./sbin/tool", Typeflag: tar.TypeSymlink, Linkname: "/bin/sh"}, ""},
		rootFile{tar.Header{Name: "usr/share/" + strings.Repeat("a", 120), Format: tar.FormatPAX}, "ok"},
		rootFile{tar.Header{Name: "usr/share/" + strings.Repeat("b", 120), Format: tar.FormatGNU}, "ok"},
	)
	raw := append(rootTar(t, files...), make([]byte, 1024)...)
	if err := checkRootFS(context.Background(), bytes.NewReader(gz(raw))); err != nil {
		t.Fatal(err)
	}
}

func TestRootFSRejectUnsafeMembers(t *testing.T) {
	sym := func(name, target string) tar.Header {
		return tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target}
	}
	for key, headers := range map[string][]tar.Header{
		"duplicate":        {{Name: "bin/sh"}},
		"relative":         {{Name: "a/../b"}},
		"escape":           {{Name: "../outside"}},
		"absolute":         {{Name: "/etc/foo"}},
		"drive-prefix":     {{Name: "C:/outside"}},
		"colon":            {{Name: "etc/key:metadata"}},
		"windows":          {{Name: "C:\\outside"}},
		"control":          {{Name: "etc/foo\nbar"}},
		"redirection":      {sym("a", "/tmp"), {Name: "a/file"}},
		"reverse-order":    {{Name: "a/file"}, sym("a", "/tmp")},
		"file-parent":      {{Name: "a/file"}, {Name: "a"}},
		"deep":             {{Name: strings.Repeat("a/", 64) + "leaf"}},
		"link-up":          {sym("./etc/name", "../../outside")},
		"link-absolute-up": {sym("a", "/../b")},
		"link-ambiguous":   {sym("a", "dir/../outside")},
		"link-dir-cycle":   {sym("a", "a/file")},
		"link-loop":        {sym("a", "b"), sym("b", "a")},
		"link-empty":       {sym("a", "")},
		"hard-link":        {{Name: "a", Typeflag: tar.TypeLink, Linkname: "bin/sh"}},
		"device":           {{Name: "dev/mem", Typeflag: tar.TypeChar}},
		"fifo":             {{Name: "pipe", Typeflag: tar.TypeFifo}},
		"owner":            {{Name: "a", Uid: 65536}},
		"setuid":           {{Name: "a", Mode: 04755}},
		"xattr":            {{Name: "a", Xattrs: map[string]string{"security.capability": "metadata"}}},
		"GNU-long":         {{Name: "../" + strings.Repeat("a", 120), Format: tar.FormatGNU}},
		"PAX-long":         {{Name: "../" + strings.Repeat("b", 120), Format: tar.FormatPAX}},
	} {
		t.Run(key, func(t *testing.T) {
			files := rootFixture()
			for _, h := range headers {
				files = append(files, rootFile{Header: h})
			}
			if err := checkRootFS(t.Context(), bytes.NewReader(gz(rootTar(t, files...)))); !errors.Is(err, ErrRootFS) {
				t.Fatalf("expected unsafe member rejection, got %v", err)
			}
		})
	}
}

func TestRootFSRejectMissingOrWrongMarkers(t *testing.T) {
	for key, alter := range map[string]func([]rootFile){
		"release":           func(f []rootFile) { f[0].Name = "other" },
		"architecture":      func(f []rootFile) { f[0].body = strings.Replace(f[0].body, "x86_64", "arm64", 1) },
		"distribution":      func(f []rootFile) { f[0].body = strings.Replace(f[0].body, "OpenWrt", "Example", 1) },
		"identity-conflict": func(f []rootFile) { f[0].body += "DISTRIB_ID='iStoreOS'\n" },
		"target":            func(f []rootFile) { f[0].body = strings.Replace(f[0].body, "x86/64", "x86/generic", 1) },
		"init":              func(f []rootFile) { f[1].Name = "sbin/not-init" },
		"ELF-machine":       func(f []rootFile) { f[1].body = strings.Replace(f[1].body, "\x3e", "\xb7", 1) },
		"executable":        func(f []rootFile) { f[2].Mode = 0644 },
		"shell":             func(f []rootFile) { f[3].Name = "bin/not-sh" },
		"missing-target":    func(f []rootFile) { f[3].Linkname = "absent" },
	} {
		t.Run(key, func(t *testing.T) {
			files := rootFixture()
			alter(files)
			if err := checkRootFS(t.Context(), bytes.NewReader(gz(rootTar(t, files...)))); !errors.Is(err, ErrRootFS) {
				t.Fatalf("unexpected marker result: %v", err)
			}
		})
	}
}

func TestRootFSRejectTruncatedOrConcatenatedStreams(t *testing.T) {
	raw := rootTar(t, rootFixture()...)
	valid := gz(raw)
	crc := bytes.Clone(valid)
	crc[len(crc)-8] ^= 1
	header := bytes.Clone(raw)
	header[1] ^= 1
	for key, data := range map[string][]byte{
		"not-tar":          gz([]byte("not a rootfs")),
		"empty-tar":        gz(rootTar(t)),
		"gzip-truncated":   valid[:len(valid)-1],
		"crc":              crc,
		"tar-checksum":     gz(header),
		"no-end-blocks":    gz(raw[:len(raw)-1024]),
		"single-end-block": gz(raw[:len(raw)-512]),
		"short-padding":    gz(append(bytes.Clone(raw), 0)),
		"trailing-tar":     gz(append(bytes.Clone(raw), raw...)),
		"trailing-stream":  append(bytes.Clone(valid), gz(nil)...),
		"trailing-bytes":   append(bytes.Clone(valid), 0),
	} {
		t.Run(key, func(t *testing.T) {
			if err := checkRootFS(t.Context(), bytes.NewReader(data)); !errors.Is(err, ErrRootFS) {
				t.Fatalf("unexpected archive result: %v", err)
			}
		})
	}
}

func TestRootFSLimitsAndCancellation(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "large", Size: rootMaxFile + 1}); err != nil {
		t.Fatal(err)
	}
	if err := checkRootFS(t.Context(), bytes.NewReader(gz(buf.Bytes()))); !errors.Is(err, ErrSize) {
		t.Fatal(err)
	}
	raw := rootTar(t, rootFixture()...)
	if err := scanRootFS(&rootReader{ctx: t.Context(), r: bytes.NewReader(raw), left: int64(len(raw) - 1)}); !errors.Is(err, ErrSize) {
		t.Fatal(err)
	}
	long := append(rootFixture(), rootFile{Header: tar.Header{Name: strings.Repeat("x", rootMaxHeader), Format: tar.FormatGNU}})
	if err := checkRootFS(t.Context(), bytes.NewReader(gz(rootTar(t, long...)))); !errors.Is(err, ErrSize) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := scanRootFS(&rootReader{ctx: ctx, r: bytes.NewReader(raw), left: rootMaxBytes}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestRootFSLegacyCachePreservedButNotOpened(t *testing.T) {
	m := New(t.TempDir())
	a, _ := m.find("local-rootfs-x86-64")
	old := gz([]byte("inert old cache"))
	pin := digest(old)
	blob := m.path(a, pin)
	if err := os.WriteFile(blob, old, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.index(a), []byte(pin), 0600); err != nil {
		t.Fatal(err)
	}
	if f, err := m.OpenRootFS(t.Context(), a.ID); f != nil || !errors.Is(err, ErrRootFS) {
		t.Fatal(err)
	}
	if _, err := m.Path(a.ID); !errors.Is(err, ErrRootFS) {
		t.Fatal(err)
	}
	bad := gz(rootTar(t))
	if _, err := m.Import(t.Context(), a.ID, digest(bad), bytes.NewReader(bad)); !errors.Is(err, ErrRootFS) {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(blob); err != nil || !bytes.Equal(b, old) {
		t.Fatalf("old blob lost: %v", err)
	}
	if got, err := m.pin(a); err != nil || got != pin {
		t.Fatalf("index changed: %v", err)
	}
	for _, item := range m.Catalog() {
		if item.ID == a.ID && (!item.Cached || item.SHA256 != pin) {
			t.Fatalf("old cache hidden: %+v", item)
		}
	}
	entryCount(t, m.dir, 2)
}

func TestRootFSOfficialPinIsNotAFormatOverride(t *testing.T) {
	m := New(t.TempDir())
	bad := gz([]byte("invalid tar"))
	m.items = []Artifact{{ID: "pinned", Kind: "rootfs", Format: "tar.gz", URL: "https://example.invalid", Size: int64(len(bad)), SHA256: digest(bad)}}
	if _, err := m.Import(t.Context(), "pinned", "", bytes.NewReader(bad)); !errors.Is(err, ErrRootFS) {
		t.Fatal(err)
	}
	entryCount(t, m.dir, 0)
}

// Optional, explicitly provided local fixture. No network or extraction.
func TestOfficialOpenWrtRootFS(t *testing.T) {
	name := os.Getenv("OPENWRT_ROOTFS_FIXTURE")
	if name == "" {
		t.Skip("set OPENWRT_ROOTFS_FIXTURE to the pinned OpenWrt .tar.gz")
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m := New(t.TempDir())
	a, _ := m.find("openwrt-rootfs-x86-64")
	if _, err := m.Import(t.Context(), a.ID, "", f); err != nil {
		t.Fatal(err)
	}
	g, err := m.OpenRootFS(t.Context(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	h := sha256.New()
	if n, err := io.Copy(h, g); err != nil || n != a.Size || fmt.Sprintf("%x", h.Sum(nil)) != a.SHA256 {
		t.Fatalf("read-back failed: %d bytes, %v", n, err)
	}
}
