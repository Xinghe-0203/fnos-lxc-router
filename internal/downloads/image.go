package downloads

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Extract checks the entire cached file and then streams the raw disk from the
// same open descriptor. dst must be a fresh staging file, discarded on error.
// This is only a structural MBR check; the guest must still pass network and
// filesystem preflight before attachment to any real LAN.
func (m *Manager) Extract(ctx context.Context, id string, dst io.Writer) error {
	a, err := m.find(id)
	if err != nil {
		return err
	}
	if a.Kind != "image" {
		return ErrFormat
	}
	f, err := m.verified(ctx, a)
	if err != nil {
		return err
	}
	defer f.Close()
	return unpack(ctx, a, f, dst, MaxImageBytes)
}

func unpack(ctx context.Context, a Artifact, r io.Reader, dst io.Writer, limit int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var compressed *bufio.Reader
	switch a.Format {
	case "img.gz":
		compressed = bufio.NewReader(r)
		g, err := gzip.NewReader(compressed)
		if err != nil {
			return fmt.Errorf("无法打开 gzip 系统盘: %w", err)
		}
		defer g.Close()
		g.Multistream(false)
		r = g
	case "img":
	default:
		return ErrFormat
	}

	// Fail closed for GPT-only firmware, non-disk data and truncated images.
	var sector [512]byte
	if _, err := io.ReadFull(r, sector[:]); err != nil || binary.LittleEndian.Uint16(sector[510:]) != 0xaa55 {
		return ErrFormat
	}
	var end int64
	var ranges [][2]int64
	for pos := 446; pos < 510; pos += 16 {
		part := sector[pos : pos+16]
		if part[4] == 0 {
			continue
		}
		start := int64(binary.LittleEndian.Uint32(part[8:12]))
		length := int64(binary.LittleEndian.Uint32(part[12:16]))
		if (part[0] != 0 && part[0] != 0x80) || part[4] == 0xee || start == 0 || length == 0 {
			return ErrFormat
		}
		for _, other := range ranges {
			if start < other[1] && other[0] < start+length {
				return ErrFormat
			}
		}
		ranges = append(ranges, [2]int64{start, start + length})
		end = max(end, (start+length)*512)
	}
	if end == 0 {
		return ErrFormat
	}
	if end > limit {
		return ErrSize
	}

	n, err := copyLimited(ctx, dst, io.MultiReader(bytes.NewReader(sector[:]), r), limit, nil)
	if err != nil {
		return err
	}
	if n < end || n%512 != 0 {
		return ErrFormat
	}
	if compressed != nil {
		if err := checkDiskTail(a, compressed); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// iStoreOS 24.10.8-2026073111 appends a 532-byte OpenWrt fwtool FWx0
// signature record *after* gzip. Pin those exact bytes, not just a magic
// suffix, and never write them to the raw disk. The complete release SHA
// has already been checked. This does not verify the signer's identity.
// https://github.com/openwrt/fwtool/blob/master/fwimage.h
func checkDiskTail(a Artifact, r *bufio.Reader) error {
	if a.ID == "istoreos-24-x86-64" && a.URL != "" && a.SHA256 == istore24Pin {
		const expected = "a2236c345be10c44e13a6577b65e44e0bb24cc0a39bb28133f173f0e414f9f10"
		var trailer [532]byte
		if _, err := io.ReadFull(r, trailer[:]); err != nil || fmt.Sprintf("%x", sha256.Sum256(trailer[:])) != expected {
			return errors.New("iStoreOS 24 系统盘的固件尾部校验失败")
		}
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return errors.New("gzip 系统盘包含多余的数据")
	}
	return nil
}
