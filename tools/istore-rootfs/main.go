// Command istore-rootfs prepares offline research artifacts, never an instance.
// It does not download files, mount disks, call subprocesses or run guest code.
package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"fnos-router/internal/downloads"
)

// Inputs to the first stage are pinned by downloads.Manager. The following
// are independent reproducibility checks for the exact, unpadded SquashFS
// bytes and the raw output from Debian sqfs2tar 1.3.2, respectively.
type profile struct {
	version string
	sqSize  int64
	sqHash  string
	tarSize int64
	tarHash string
	entries int
}

var profiles = map[string]profile{
	"istoreos-x86-64": {
		version: "25.12.6-2026112721",
		sqSize:  223673321,
		sqHash:  "6bfef27bb74236deae1db76f1ef5a44f53e7fc13f5f467ba79120cf7619e4477",
		tarSize: 740765184,
		tarHash: "3ea8d1c8e0b6fa17145dc838ffc88aee511b2b597c36577b4f4d903f5977312b",
		entries: 8022,
	},
	"istoreos-24-x86-64": {
		version: "24.10.8-2026073111",
		sqSize:  230567680,
		sqHash:  "eb71c816421c1620df4f98ec9395faca9d6c943c2d1a34c12f9274251bc602a0",
		tarSize: 804098048,
		tarHash: "786230fd9cd90c2e6298e6a22247946448b2177513267cb318c89e376b59bf68",
		entries: 10131,
	},
}

func main() {
	id := flag.String("id", "", "清单 ID：istoreos-x86-64 或 istoreos-24-x86-64")
	stage := flag.String("stage", "", "audit-source（只读来源复核）、squashfs（固定版整盘）或 rootfs（固定版 sqfs2tar 输出）")
	input := flag.String("in", "", "本地普通文件；rootfs 阶段也接受 - 表示标准输入")
	out := flag.String("out", "", "转换目标新文件名；audit-source 不接受输出路径")
	flag.Parse()
	audit := *stage == "audit-source"
	if flag.NArg() != 0 || *input == "" || (audit && *out != "") || (!audit && *out == "") {
		flag.Usage()
		os.Exit(2)
	}
	if audit {
		os.Exit(auditSource(*id, *input, os.Stdout, os.Stderr))
	}
	digest, err := prepare(context.Background(), *id, *stage, *input, *out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "仅限离线验证。仍包含原版网络、DHCP、来宾内核模块和启动服务，禁止直接接入局域网。")
	fmt.Printf("%s  %s\n", digest, *out)
}

// All staging is private. Publish only a complete validated regular file.
// A hard link is atomic, on the same file system, and never replaces a name.
func prepare(ctx context.Context, id, stage, input, out string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	p, ok := profiles[id]
	if !ok {
		return "", downloads.ErrUnknown
	}
	if !(stage == "squashfs" && strings.HasSuffix(out, ".squashfs") || stage == "rootfs" && strings.HasSuffix(out, ".tar.gz")) || strings.ContainsAny(out, "\n\r\\") {
		return "", errors.New("阶段与输出文件名不匹配；仅允许 .squashfs 或 .tar.gz")
	}
	if _, err := os.Lstat(out); err == nil {
		return "", os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var src io.Reader = os.Stdin
	if input == "-" && stage != "rootfs" {
		return "", errors.New("整盘固件必须是本地普通文件")
	}
	if input != "-" {
		before, err := os.Lstat(input)
		if err != nil || !before.Mode().IsRegular() {
			return "", errors.New("输入不是普通文件")
		}
		f, err := os.OpenFile(input, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "", err
		}
		defer f.Close()
		if st, err := f.Stat(); err != nil || !os.SameFile(before, st) {
			return "", errors.New("输入不是普通文件")
		}
		src = f
	}
	dir, err := os.MkdirTemp(filepath.Dir(out), ".istore-stage-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	tmp, err := os.CreateTemp(dir, "candidate-")
	if err != nil {
		return "", err
	}
	defer tmp.Close()
	cache := downloads.New(filepath.Join(dir, "cache"))
	hash := sha256.New()
	dst := io.MultiWriter(tmp, hash)
	if stage == "squashfs" {
		err = readPartition(ctx, cache, id, p, src, dst)
	} else {
		err = convert(ctx, dir, p, src, dst)
	}
	if err != nil {
		return "", err
	}
	digest := fmt.Sprintf("%x", hash.Sum(nil))
	if stage == "squashfs" {
		if digest != p.sqHash {
			return "", downloads.ErrChecksum
		}
	} else {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
		// Enforce the exact same independent archive checks as the manager.
		if _, err := cache.Import(ctx, "local-rootfs-x86-64", digest, tmp); err != nil {
			return "", err
		}
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := os.Link(tmp.Name(), out); err != nil {
		return "", err
	}
	return digest, nil
}

func readPartition(ctx context.Context, cache *downloads.Manager, id string, p profile, src io.Reader, dst io.Writer) error {
	a, err := downloads.PinnedFirmware(id)
	if err != nil || a.Version != p.version || p.sqSize <= 96 || p.sqSize > 524288*512 {
		return errors.New("发布清单发生变化，请先重新审查分区和摘要")
	}
	if _, err := cache.Import(ctx, id, "", src); err != nil {
		return err
	}
	// Both exact Legacy releases use MBR p2 at sector 263168. Copy only
	// SquashFS bytes_used, excluding padding, boot and user data partitions.
	w := &window{dst: dst, start: 263168 * 512, size: p.sqSize}
	if err := cache.Extract(ctx, id, w); err != nil {
		return err
	}
	if w.pos != 2550923264 {
		return downloads.ErrSize
	}
	return nil
}

type window struct {
	dst              io.Writer
	start, size, pos int64
}

func (w *window) Write(p []byte) (int, error) {
	end := w.pos + int64(len(p))
	lo, hi := max(w.pos, w.start), min(end, w.start+w.size)
	if lo < hi {
		n, err := w.dst.Write(p[lo-w.pos : hi-w.pos])
		if err != nil {
			return int(lo-w.pos) + n, err
		}
		if int64(n) != hi-lo {
			return int(lo-w.pos) + n, io.ErrShortWrite
		}
	}
	w.pos = end
	return len(p), nil
}

// Never parse an unverified tar stream, including the output of a different
// converter. Stage the exact bytes first, without following any tar paths.
func convert(ctx context.Context, dir string, p profile, src io.Reader, dst io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := os.CreateTemp(dir, "sealed-")
	if err != nil {
		return err
	}
	defer os.Remove(raw.Name())
	defer raw.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(raw, h), io.LimitReader(src, p.tarSize+1))
	if err != nil {
		return err
	}
	if n != p.tarSize {
		return downloads.ErrSize
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != p.tarHash {
		return downloads.ErrChecksum
	}
	if _, err := raw.Seek(0, io.SeekStart); err != nil {
		return err
	}
	gz, err := gzip.NewWriterLevel(dst, gzip.BestSpeed)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gz)
	if err := normalize(ctx, tar.NewReader(raw), tw, p.entries); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// Runtime devices must be provided by a separately reviewed container
// runtime. These are the only adaptations applied to the two audited trees.
func normalize(ctx context.Context, tr *tar.Reader, tw *tar.Writer, count int) error {
	console := false
	setuid := make(map[string]bool)
	for _, bin := range strings.Fields("chage chfn chsh expiry gpasswd newgidmap newgrp newuidmap passwd su") {
		setuid["./usr/bin/"+bin] = true
	}
	for i := 0; ; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if err == io.EOF {
			if !console || len(setuid) != 0 || i != count {
				return errors.New("条目总数、设备或特权文件清单不匹配")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if i >= count {
			return downloads.ErrSize
		}
		switch h.Typeflag {
		case tar.TypeChar:
			if console || h.Name != "./dev/console" || h.Devmajor != 5 || h.Devminor != 1 || h.Size != 0 {
				return downloads.ErrRootFS
			}
			console = true
			continue
		case tar.TypeReg, tar.TypeDir, tar.TypeSymlink:
		default:
			return downloads.ErrRootFS
		}
		if h.Mode&06000 != 0 {
			if !setuid[h.Name] || h.Typeflag != tar.TypeReg || h.Mode != 04755 {
				return downloads.ErrRootFS
			}
			delete(setuid, h.Name)
			h.Mode = 0755
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if _, err := io.Copy(tw, tr); err != nil {
			return err
		}
	}
}
