package main

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"fnos-router/internal/lxcroot"
)

const rootfsCache = "/var/lib/fnos-router-lxc/rootfs"

var artifactPath = regexp.MustCompile(`^/vol[0-9]+/@appdata/fnos-router/downloads/[a-z0-9][a-z0-9-]{0,40}-[a-f0-9]{64}\.(tar\.gz|img\.gz|img|ipk|apk)$`)

// openVerifiedArtifact re-checks a cached artifact named by the panel: the
// path must be a regular, non-linked file inside the application download
// directory and its size and SHA-256 must match what the manager reported.
func openVerifiedArtifact(path, sha string, size int64) (*os.File, error) {
	if !artifactPath.MatchString(path) || len(sha) != 64 || size <= 0 || size > 8<<30 {
		return nil, errors.New("依赖文件路径或摘要无效")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return nil, errors.New("依赖文件缺失或大小不符")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("依赖文件无法打开")
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(info, after) || !after.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("依赖文件发生变化")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, size+1))
	if err != nil || n != size || hex.EncodeToString(h.Sum(nil)) != sha {
		f.Close()
		return nil, errors.New("依赖文件摘要校验失败")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, errors.New("依赖文件无法重读")
	}
	return f, nil
}

type partition struct {
	start, length int64
	kind          byte
}

func readMBR(r io.Reader) ([]partition, error) {
	var sector [512]byte
	if _, err := io.ReadFull(r, sector[:]); err != nil {
		return nil, errors.New("系统盘不完整")
	}
	if binary.LittleEndian.Uint16(sector[510:]) != 0xaa55 {
		return nil, errors.New("仅支持 Legacy BIOS 的 MBR 系统盘")
	}
	parts := []partition{}
	for i := 0; i < 4; i++ {
		entry := sector[446+i*16 : 462+i*16]
		if entry[4] == 0 {
			continue
		}
		start := int64(binary.LittleEndian.Uint32(entry[8:12])) * 512
		length := int64(binary.LittleEndian.Uint32(entry[12:16])) * 512
		if start <= 0 || length <= 0 {
			continue
		}
		parts = append(parts, partition{start: start, length: length, kind: entry[4]})
	}
	if len(parts) == 0 {
		return nil, errors.New("系统盘没有可用分区")
	}
	return parts, nil
}

func imageReader(f *os.File, format string) (io.Reader, func() error, error) {
	if format == "img" {
		return f, func() error { return nil }, nil
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, nil, errors.New("系统盘 gzip 解压失败")
	}
	gz.Multistream(false)
	return gz, gz.Close, nil
}

// squashPartition locates the squashfs root partition of an OpenWrt/iStoreOS
// x86 combined image by peeking at each partition start. It never writes.
func squashPartition(ctx context.Context, f *os.File, format string) (partition, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return partition{}, errors.New("系统盘无法重读")
	}
	r, closer, err := imageReader(f, format)
	if err != nil {
		return partition{}, err
	}
	defer closer()
	parts, err := readMBR(r)
	if err != nil {
		return partition{}, err
	}
	var offset int64 = 512
	for _, p := range parts {
		if err := ctx.Err(); err != nil {
			return partition{}, err
		}
		if p.start < offset {
			continue
		}
		if _, err := io.CopyN(io.Discard, r, p.start-offset); err != nil {
			return partition{}, errors.New("系统盘分区不可读")
		}
		offset = p.start
		var magic [4]byte
		if _, err := io.ReadFull(r, magic[:]); err != nil {
			return partition{}, errors.New("系统盘分区不可读")
		}
		offset += 4
		if string(magic[:]) == "hsqs" {
			return p, nil
		}
	}
	return partition{}, errors.New("未在系统盘中找到 squashfs 根分区")
}

func writePartition(ctx context.Context, f *os.File, format string, p partition, dest string) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return errors.New("系统盘无法重读")
	}
	r, closer, err := imageReader(f, format)
	if err != nil {
		return err
	}
	defer closer()
	if _, err := io.CopyN(io.Discard, r, p.start); err != nil {
		return errors.New("系统盘分区不可读")
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("无法创建临时分区文件")
	}
	defer out.Close()
	written, err := io.CopyN(out, r, p.length)
	if err != nil && written != p.length {
		return errors.New("系统盘分区不完整")
	}
	return out.Sync()
}

// imageRootFS converts a verified combined disk image into a container root
// directory. The result is cached by artifact id and digest so repeated
// container creations do not re-extract the image.
func imageRootFS(ctx context.Context, id, path, sha, format string, size int64) (string, error) {
	if !lxcImageID.MatchString(id) || len(sha) != 64 {
		return "", errors.New("系统盘标识或摘要无效")
	}
	if _, err := hex.DecodeString(sha); err != nil {
		return "", errors.New("系统盘摘要无效")
	}
	if format != "img.gz" && format != "img" {
		return "", errors.New("仅支持 .img.gz 或 .img 系统盘")
	}
	if err := os.MkdirAll(rootfsCache, 0700); err != nil {
		return "", errors.New("无法准备 rootfs 缓存目录")
	}
	dest := filepath.Join(rootfsCache, id+"-"+sha[:16])
	marker := filepath.Join(dest, ".fnos-rootfs-ready")
	if raw, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(raw)) == sha {
		return dest, nil
	}
	src, err := openVerifiedArtifact(path, sha, size)
	if err != nil {
		return "", err
	}
	defer src.Close()
	part, err := squashPartition(ctx, src, format)
	if err != nil {
		return "", err
	}
	unsquash := toolPath("unsquashfs")
	if unsquash == "" {
		return "", errors.New("系统缺少 unsquashfs，请重新安装或启动应用以补齐依赖")
	}
	tmp, err := os.MkdirTemp(rootfsCache, ".convert-")
	if err != nil {
		return "", errors.New("无法创建转换目录")
	}
	defer os.RemoveAll(tmp)
	if err := requireSpace(tmp, part.length); err != nil {
		return "", err
	}
	squash := filepath.Join(tmp, "root.squashfs")
	if err := writePartition(ctx, src, format, part, squash); err != nil {
		return "", err
	}
	out := filepath.Join(tmp, "rootfs")
	if o, err := runWithSpace(ctx, tmp, nil, unsquash, "-no-xattrs", "-d", out, squash); err != nil {
		if o == "" {
			return "", err
		}
		return "", fmt.Errorf("解压 rootfs 失败：%s", firstLine(o))
	}
	if err := verifyExtractedRootFS(out); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(out, ".fnos-rootfs-ready"), []byte(sha+"\n"), 0600); err != nil {
		return "", errors.New("无法写入 rootfs 标记")
	}
	if err := os.RemoveAll(dest); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("无法替换旧 rootfs 缓存")
	}
	if err := os.Rename(out, dest); err != nil {
		return "", errors.New("无法发布 rootfs 缓存")
	}
	return dest, nil
}

// copyTree duplicates a prepared rootfs into a fresh container directory.
func copyTree(ctx context.Context, src, dest string) error {
	cp := toolPath("cp")
	if cp == "" {
		return errors.New("系统缺少 cp")
	}
	if err := os.MkdirAll(dest, 0755); err != nil {
		return errors.New("无法创建容器 rootfs 目录")
	}
	if err := checkCopySpace(ctx, src, dest); err != nil {
		return err
	}
	if o, err := runWithSpace(ctx, dest, nil, cp, "-a", src+"/.", dest+"/"); err != nil {
		if o == "" {
			return err
		}
		return fmt.Errorf("复制 rootfs 失败：%s", firstLine(o))
	}
	return nil
}

// materialiseRootFS fills dest with the guest root filesystem described by
// spec: a verified rootfs archive, or a verified disk image converted once.
func materialiseRootFS(ctx context.Context, spec lxcroot.InstanceSpec, dest string) error {
	switch spec.ImageFormat {
	case "tar.gz", "":
		f, err := openVerifiedArtifact(spec.ImagePath, spec.ImageSHA256, spec.ImageSize)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := os.Mkdir(dest, 0755); err != nil {
			return errors.New("无法创建 rootfs 目录")
		}
		return extractRootFS(ctx, f, dest)
	case "img.gz", "img":
		prepared, err := imageRootFS(ctx, spec.ImageID, spec.ImagePath, spec.ImageSHA256, spec.ImageFormat, spec.ImageSize)
		if err != nil {
			return err
		}
		return copyTree(ctx, prepared, dest)
	default:
		return errors.New("不支持的镜像格式")
	}
}
