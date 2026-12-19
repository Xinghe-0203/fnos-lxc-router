package lxcportable

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fnos-router/internal/downloads"
)

// Optional static check using two lab caches prepared by the project's
// istore-rootfs tool. No extraction, firmware execution or production
// ownership is simulated here: check archive representation only.
func TestIStoreColdLayout(t *testing.T) {
	base := os.Getenv("FNOS_COLD_LAYOUT_FIXTURES")
	if base == "" {
		t.Skip("no offline archives supplied")
	}
	for _, tc := range []struct {
		v, pin, alt    string
		entries        int
		data, tarBytes int64
		tarDigest      string
	}{
		{"24", "bc958805ed17536399d07f9297b1dcdbf13d3b7c94744d42e791e3f4684008df", "64a32c1586786d95885df75d2aedad65f41f850e0db5252606fad53cc0bababb", 10130, 796151319, 804099584, "4e0006187d3952616ab4ee309d42a3b9ba16dfebf08b5e2c87c2ccaec2f8a0e1"},
		{"25", "2887079195931992968a1588d7f09f236a78d33fad6ec33452aae194c630c6ec", "f7b282ce1f7edecc57dadfc2c18f73a9675e24204b6c568977bbd42242d997fb", 8021, 734484206, 740768768, "de2f45213c134fad1d3cdf172a04ce02e4fe3c49b0f8f75259852dd7674280b7"},
	} {
		t.Run(tc.v, func(t *testing.T) {
			c := downloads.New(filepath.Join(base, tc.v, "downloads"))
			f, err := c.OpenRootFS(t.Context(), "local-rootfs-x86-64")
			must(t, err)
			defer f.Close()
			raw := sha256.New()
			_, err = io.Copy(raw, io.LimitReader(f, downloads.MaxCompressedBytes+1))
			must(t, err)
			if pin := hex.EncodeToString(raw.Sum(nil)); pin != tc.pin && pin != tc.alt {
				t.Fatal("wrong offline archive")
			}
			_, err = f.Seek(0, io.SeekStart)
			must(t, err)
			gz, err := gzip.NewReader(f)
			must(t, err)
			defer gz.Close()
			body := &io.LimitedReader{R: gz, N: (2 << 30) + 1}
			tr := tar.NewReader(body)
			tmp, err := os.CreateTemp(t.TempDir(), "layout-")
			must(t, err)
			defer tmp.Close()
			digest := sha256.New()
			tw := tar.NewWriter(io.MultiWriter(tmp, digest))
			var tree inventory
			for {
				h, err := tr.Next()
				if err == io.EOF {
					break
				}
				must(t, err)
				name := strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/")
				if name == "" && h.Name == "./" {
					name = "."
				}
				item := entry(name, h.Typeflag, h.Size, h.Mode, h.Uid, h.Gid, h.ModTime, h.Linkname)
				must(t, tree.observe(item))
				must(t, tw.WriteHeader(item))
				_, err = io.CopyN(tw, tr, h.Size)
				must(t, err)
			}
			_, err = io.Copy(io.Discard, body)
			must(t, err)
			if body.N == 0 {
				t.Fatal("decompression limit")
			}
			must(t, tree.complete(t.Context()))
			must(t, tw.Close())
			size, err := tmp.Seek(0, io.SeekEnd)
			must(t, err)
			if len(tree.nodes) != tc.entries || tree.bytes != tc.data || size != tc.tarBytes || hex.EncodeToString(digest.Sum(nil)) != tc.tarDigest {
				t.Fatal("unreviewed inventory or capacity")
			}
			m := Manifest{Entries: tc.entries, DataBytes: tc.data, TarBytes: size, SHA256: hex.EncodeToString(digest.Sum(nil))}
			must(t, readTree(t.Context(), tmp, m, nil))
			// A valid signed-style rootfs layout is not evidence the owner
			// actually installed or configured OpenClash on the stopped disk.
			apps := newAppCheck()
			defer apps.clear()
			if err := readTree(t.Context(), tmp, m, apps); !errors.Is(err, ErrAppData) {
				t.Fatal("factory disk mistaken for an application backup", err)
			}
			t.Logf("entries=%d dataBytes=%d tarBytes=%d sha256=%s", m.Entries, m.DataBytes, m.TarBytes, m.SHA256)
		})
	}
}
