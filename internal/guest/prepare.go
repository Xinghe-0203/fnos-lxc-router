package guest

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// ErrManual is the only error on which a manager may offer PrepareIsolated.
// It never indicates that guest networking is safe to enable.
var ErrManual = errors.New("此镜像或主机需要断网启动，在来宾串口内完成初始配置")
var errLayout = errors.New("首版仅支持可信的 x86_64 BIOS combined raw 镜像，未识别系统分区或镜像不完整")

// Prepare provisions a private copy of a verified, uncompressed fresh image.
// Do not call on a live disk, an imported backup, or operator-provided paths.
// dest must be a new path under a caller-owned, private instance directory.
func Prepare(ctx context.Context, source, dest string, n Network) error {
	return prepare(ctx, source, dest, n, runGuestfish)
}

// PrepareIsolated copies a verified image with no config changes. The guest
// can still be a DHCP server! Require a disconnected first boot, the console
// instructions, and explicit operator confirmation before enabling the NIC.
func PrepareIsolated(ctx context.Context, source, dest string, n Network) error {
	return prepare(ctx, source, dest, n, nil)
}

// inspectRaw recognizes a narrow OpenWrt x86 layout: kernel (1), root (2),
// optional data (3). The kernel partition can also be ext4. Never infer root
// from the first writable partition or try to mount a squashfs overlay.
func inspectRaw(f io.ReaderAt, size int64) (squash bool, err error) {
	var mbr [512]byte
	if size%512 != 0 || size < 4096 {
		return false, errLayout
	}
	if _, err = f.ReadAt(mbr[:], 0); err != nil {
		return false, errLayout
	}
	if !bytes.Equal(mbr[510:], []byte{0x55, 0xaa}) || string(mbr[:4]) == "QFI\xfb" || string(mbr[:8]) == "vhdxfile" {
		return false, errLayout
	}
	end := int64(512)
	var root int64
	for i := 0; i < 4; i++ {
		entry := mbr[446+i*16 : 462+i*16]
		if i == 3 || (i == 2 && entry[4] == 0) {
			if !bytes.Equal(entry, make([]byte, 16)) {
				return false, errLayout
			}
			continue
		}
		start := int64(binary.LittleEndian.Uint32(entry[8:12])) * 512
		length := int64(binary.LittleEndian.Uint32(entry[12:])) * 512
		if (entry[0] != 0 && entry[0] != 0x80) || entry[4] != 0x83 || start < end || length < 2048 || start+length > size {
			return false, errLayout
		}
		if i == 1 {
			root = start
		}
		end = start + length
	}
	var super [2048]byte
	if _, err = f.ReadAt(super[:], root); err != nil {
		return false, errLayout
	}
	if string(super[:4]) == "hsqs" {
		return true, nil
	}
	// ext2/3/4 share a magic; guestfish must confirm the actual type and
	// OpenWrt architecture before a read/write pass is permitted.
	if binary.LittleEndian.Uint16(super[1024+56:]) != 0xef53 {
		return false, errLayout
	}
	return false, nil
}

func prepare(ctx context.Context, source, dest string, n Network, run fishRunner) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := Validate(n); err != nil {
		return err
	}
	dest, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	if _, e := os.Lstat(dest); !os.IsNotExist(e) {
		if e != nil {
			return e
		}
		return os.ErrExist
	}
	st, err := os.Lstat(source)
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("源镜像必须是受管普通文件")
	}
	src, err := os.Open(source)
	if err != nil {
		return err
	}
	defer src.Close()
	opened, err := src.Stat()
	if err != nil || !os.SameFile(st, opened) || !opened.Mode().IsRegular() {
		return errors.New("源镜像已变化")
	}
	squash, err := inspectRaw(src, opened.Size())
	if err != nil {
		return err
	}
	if run != nil && squash {
		return ErrManual
	}

	stage, err := os.CreateTemp(filepath.Dir(dest), ".guest-*.raw")
	if err != nil {
		return err
	}
	defer os.Remove(stage.Name())
	defer stage.Close()
	if err = copySparse(ctx, src, stage, opened.Size()); err != nil {
		return err
	}
	latest, err := src.Stat()
	if err != nil || latest.Size() != opened.Size() || !latest.ModTime().Equal(opened.ModTime()) {
		return errors.New("源镜像已变化")
	}
	if run != nil {
		if err = provision(ctx, stage.Name(), n, run); err != nil {
			return err
		}
	}
	if err = stage.Sync(); err != nil {
		return err
	}
	if err = stage.Close(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	// Atomic no-replace publish, even if another operation raced us. Both
	// names live on the same private filesystem; the staging name is removed.
	return os.Link(stage.Name(), dest)
}

func copySparse(ctx context.Context, src io.Reader, dst *os.File, size int64) error {
	buf := make([]byte, 1<<20)
	zeros := make([]byte, len(buf))
	for left := size; left > 0; {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := buf[:min(left, int64(len(buf)))]
		if _, err := io.ReadFull(src, chunk); err != nil {
			return err
		}
		if bytes.Equal(chunk, zeros[:len(chunk)]) {
			if _, err := dst.Seek(int64(len(chunk)), io.SeekCurrent); err != nil {
				return err
			}
		} else if _, err := dst.Write(chunk); err != nil {
			return err
		}
		left -= int64(len(chunk))
	}
	return dst.Truncate(size)
}
