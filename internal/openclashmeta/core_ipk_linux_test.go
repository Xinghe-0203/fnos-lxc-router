package openclashmeta

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
)

// A non-runnable, synthetic header (no program table or executable code).
func syntheticCore() []byte {
	var header [64]byte
	copy(header[:], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	header[16], header[18] = 2, 62
	return header[:]
}

type coreItem struct {
	name string
	mode int64
	kind byte
	raw  []byte
}

func coreFixtureTar(t *testing.T, format tar.Format, items ...coreItem) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, it := range items {
		h := tar.Header{Format: format, Name: it.name, Typeflag: it.kind, Mode: it.mode, Size: int64(len(it.raw))}
		if h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeLink {
			h.Linkname = "ignored"
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(it.raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func coreFixtureIPK(t *testing.T, m Manifest, mode string) []byte {
	t.Helper()
	format := tar.FormatUSTAR
	if mode == "gnu" {
		format = tar.FormatGNU
	}
	control := []coreItem{{"./", 0755, tar.TypeDir, nil}, {"./control", 0644, tar.TypeReg, []byte(fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nDepends: %s\n", m.Name, m.Version, m.Arch, strings.Join(m.Depends, ", ")))}}
	data := []coreItem{{"./", 0755, tar.TypeDir, nil}, {"./etc/", 0755, tar.TypeDir, nil}, {"./etc/openclash/", 0755, tar.TypeDir, nil}, {"./etc/openclash/core/", 0755, tar.TypeDir, nil}, {coreDataName, 0755, tar.TypeReg, syntheticCore()}}
	file := &data[len(data)-1]
	switch mode {
	case "script":
		control = append(control, coreItem{"./postinst", 0755, tar.TypeReg, []byte("not a script")})
	case "dupControl":
		control = append(control, control[1])
	case "otherControl":
		control[1].mode = 0666
	case "setuid":
		file.mode = 04755
	case "writable":
		file.mode = 0777
	case "tmp":
		file.name = "./tmp/etc/openclash/core/clash_meta"
	case "symlink":
		file.kind = tar.TypeSymlink
		file.raw = nil
	case "hardlink":
		file.kind = tar.TypeLink
		file.raw = nil
	case "wrongArch":
		file.raw[18] = 183
	case "badMagic":
		file.raw[0] = 0
	case "extra":
		data = append(data, coreItem{"./etc/init.d/openclash", 0755, tar.TypeReg, []byte("not a script")})
	case "dupData":
		data = append(data, *file)
	case "missing":
		data = data[:len(data)-1]
	case "rootMode":
		data[0].mode = 0777
	case "empty":
		file.raw = nil
	case "badParent":
		data[2].name = "./etc/other/"
	}
	inner := coreFixtureTar(t, format, data...)
	switch mode {
	case "doubleGzip":
		inner = append(inner, inner...)
	case "tail":
		inner = append(inner, 0)
	case "badCRC":
		inner[len(inner)-8] ^= 1
	}
	outer := []coreItem{{"./debian-binary", 0644, tar.TypeReg, []byte("2.0\n")}, {"./data.tar.gz", 0644, tar.TypeReg, inner}, {"./control.tar.gz", 0644, tar.TypeReg, coreFixtureTar(t, format, control...)}}
	switch mode {
	case "dupOuter":
		outer = append(outer, outer[0])
	case "extraOuter":
		outer = append(outer, coreItem{"./unrelated", 0644, tar.TypeReg, []byte("ignored")})
	case "wrongFormat":
		outer[0].raw = []byte("1.0\n")
	}
	return coreFixtureTar(t, format, outer...)
}

func TestGuestInstallCoreMediaBoundary(t *testing.T) {
	m := Manifest{Name: "mihomo", Version: "1.0-r1", Arch: "x86_64", Depends: []string{"libc"}}
	want := sum(syntheticCore())
	for _, mode := range []string{"ustar", "gnu", "script", "dupControl", "otherControl", "setuid", "writable", "tmp", "symlink", "hardlink", "wrongArch", "badMagic", "extra", "dupData", "missing", "rootMode", "empty", "badParent", "doubleGzip", "tail", "badCRC", "dupOuter", "extraOuter", "wrongFormat"} {
		t.Run(mode, func(t *testing.T) {
			pkg := string(coreFixtureIPK(t, m, mode))
			got := checkedCoreIPK(t.Context(), pkg, want)
			if got != (mode == "ustar" || mode == "gnu") {
				t.Fatalf("unexpected core validation: %t", got)
			}
			if got {
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if checkedCoreIPK(ctx, pkg, want) || checkedCoreIPK(t.Context(), pkg, sum([]byte("other"))) ||
					checkedCoreIPK(t.Context(), pkg+pkg, want) || checkedCoreIPK(t.Context(), pkg[:len(pkg)-1], want) {
					t.Fatal("unreviewed core bytes accepted")
				}
			}
		})
	}
}

func TestGuestInstallNoHiddenArchiveTail(t *testing.T) {
	plain := archive(t, item{"./test", []byte("data")})
	r, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	read := func(h *tar.Header, r io.Reader) bool { _, e := io.Copy(io.Discard, r); return e == nil }
	for _, mut := range [][]byte{raw[:len(raw)-512], append(bytes.Clone(raw), raw...), append(bytes.Clone(raw), 1)} {
		var b bytes.Buffer
		gz := gzip.NewWriter(&b)
		if _, err := gz.Write(mut); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		if walkCoreTar(t.Context(), b.String(), 32<<10, read) {
			t.Fatal("hidden tar continuation accepted")
		}
	}
}
