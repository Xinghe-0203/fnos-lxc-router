package openclashmeta

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"strings"
)

const coreDataName = "./etc/openclash/core/clash_meta"

// Walk only the reviewed GNU/USTAR subset. Check actual header consumption
// because archive/tar can silently consume long-name and PAX side records.
// No extraction, network access or execution. Require a single gzip stream,
// complete tar end markers, and only bounded zero padding after the archive.
func walkCoreTar(ctx context.Context, raw string, limit int64, visit func(*tar.Header, io.Reader) bool) bool {
	input := strings.NewReader(raw)
	gz, err := gzip.NewReader(input)
	if err != nil {
		return false
	}
	defer gz.Close()
	gz.Multistream(false)
	body := &io.LimitedReader{R: cancellable{ctx, gz}, N: limit + 1}
	tr := tar.NewReader(body)
	pad := int64(0)
	var zero [512]byte
	for i := 0; i < 8; i++ {
		before := body.N
		h, err := tr.Next()
		if err == io.EOF {
			if before-body.N != pad+1024 {
				return false
			}
			var block [512]byte
			for k := 0; k <= 20; k++ {
				_, e := io.ReadFull(body, block[:])
				if e == io.EOF {
					return ctx.Err() == nil && body.N > 0 && input.Len() == 0
				}
				if e != nil || block != zero {
					return false
				}
			}
			return false
		}
		if err != nil || before-body.N != pad+512 || h.Format != tar.FormatGNU && h.Format != tar.FormatUSTAR ||
			h.Linkname != "" || h.Uid != 0 || h.Gid != 0 || h.Devmajor != 0 || h.Devminor != 0 ||
			len(h.PAXRecords) != 0 || len(h.Xattrs) != 0 || h.Size < 0 || h.Size >= body.N {
			return false
		}
		start := body.N
		if !visit(h, tr) || start-body.N != h.Size {
			return false
		}
		pad = (-h.Size) & 511
	}
	return false
}

// The approved core IPK is a data-only delivery of ONE executable. Neither
// the core's publisher hash nor the post-install snapshot alone is enough:
// preflight must bind the embedded bytes and reject scripts, aliases, extra
// files, setuid bits, service registration and volatile storage first.
func checkedCoreIPK(ctx context.Context, raw, want string) bool {
	if ctx.Err() != nil || !validDigest(want) || len(raw) == 0 || len(raw) > 32<<20 {
		return false
	}
	outer := map[string]string{}
	if !walkCoreTar(ctx, raw, 33<<20, func(h *tar.Header, rd io.Reader) bool {
		if h.Typeflag != tar.TypeReg || h.Mode != 0644 || h.Size <= 0 || outer[h.Name] != "" {
			return false
		}
		switch h.Name {
		case "./debian-binary":
			if h.Size != 4 {
				return false
			}
		case "./control.tar.gz":
			if h.Size > 16<<10 {
				return false
			}
		case "./data.tar.gz":
			if h.Size > 32<<20 {
				return false
			}
		default:
			return false
		}
		var b strings.Builder
		b.Grow(int(h.Size))
		n, err := io.Copy(&b, rd)
		if err != nil || n != h.Size {
			return false
		}
		outer[h.Name] = b.String()
		return true
	}) || len(outer) != 3 || outer["./debian-binary"] != "2.0\n" {
		return false
	}
	root, control := false, false
	if !walkCoreTar(ctx, outer["./control.tar.gz"], 48<<10, func(h *tar.Header, rd io.Reader) bool {
		if h.Name == "./" && !root && h.Typeflag == tar.TypeDir && h.Mode == 0755 && h.Size == 0 {
			root = true
			return true
		}
		if h.Name != "./control" || control || h.Typeflag != tar.TypeReg || h.Mode != 0644 || h.Size <= 0 || h.Size > 16<<10 {
			return false
		}
		control = true
		_, err := io.Copy(io.Discard, rd)
		return err == nil
	}) || !control {
		return false
	}
	seen := map[string]bool{}
	return walkCoreTar(ctx, outer["./data.tar.gz"], 128<<20, func(h *tar.Header, rd io.Reader) bool {
		if seen[h.Name] || h.Mode != 0755 {
			return false
		}
		seen[h.Name] = true
		switch h.Name {
		case "./", "./etc/", "./etc/openclash/", "./etc/openclash/core/":
			return h.Typeflag == tar.TypeDir && h.Size == 0
		case coreDataName:
			if h.Typeflag != tar.TypeReg || h.Size < 64 {
				return false
			}
			sum := sha256.New()
			var header [64]byte
			if _, err := io.ReadFull(io.TeeReader(rd, sum), header[:]); err != nil {
				return false
			}
			kind := binary.LittleEndian.Uint16(header[16:])
			if !bytes.Equal(header[:7], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1}) || kind != 2 && kind != 3 || binary.LittleEndian.Uint16(header[18:]) != 62 {
				return false
			}
			n, err := io.Copy(sum, rd)
			return err == nil && n == h.Size-64 && hex.EncodeToString(sum.Sum(nil)) == want
		default:
			return false
		}
	}) && seen[coreDataName]
}
