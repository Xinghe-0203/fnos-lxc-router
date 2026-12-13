package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Source comes from trusted local instance records, NEVER an uploaded manifest.
// Settings is the public machine and network metadata; exclude host paths,
// tokens and credentials. Stopped must reflect a fresh hypervisor check.
type Source struct {
	ID       string
	Settings json.RawMessage
	Disks    []Disk
	EFIPath  string
	Stopped  bool
	External []string // unmanaged storage; enumerate to the operator before export
	TempDir  string   // private scratch on a suitable volume for QCOW2 flattening
}

type Disk struct {
	Path   string
	Format string // raw or qcow2
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(b)
}

type convertFunc func(context.Context, string, string) error

// Export is streaming. Discard ALL output on error, e.g. publish a temporary
// file only on success. The caller must keep the VM off throughout both passes.
func Export(ctx context.Context, src Source, w io.Writer) error {
	return export(ctx, src, w, flatten)
}

// Use the system package location, never a process-supplied PATH.
const qemuImg = "/usr/bin/qemu-img"

// Flatten only host-managed QCOW2 chains. Imported bytes are never inspected
// by qemu-img; raw input must also be explicitly marked raw at guest launch.
func flatten(ctx context.Context, src, dst string) error {
	st, err := os.Lstat(qemuImg)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Mode().Perm()&0111 == 0 {
		return errors.New("缺少受信任的系统 qemu-img")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 {
		return errors.New("系统 qemu-img 所有者未核实")
	}
	cmd := exec.CommandContext(ctx, qemuImg, "convert", "-f", "qcow2", "-O", "raw", src, dst)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("无法展开差分磁盘，请检查 qemu-img、磁盘链与剩余空间")
	}
	return nil
}

func openRegular(path string) (*os.File, int64, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, 0, errors.New("磁盘或引导变量不是普通文件")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, errors.New("无法读取磁盘或引导变量")
	}
	actual, err := f.Stat()
	if err != nil || !actual.Mode().IsRegular() || !os.SameFile(info, actual) {
		f.Close()
		return nil, 0, errors.New("读取时磁盘文件已变化")
	}
	if st, ok := actual.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		f.Close()
		return nil, 0, errors.New("不允许导出含硬链接的受管文件")
	}
	return f, actual.Size(), nil
}

func digest(ctx context.Context, f *os.File, n int64, dst io.Writer) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	hash := sha256.New()
	if _, err := io.CopyN(io.MultiWriter(hash, dst), contextReader{ctx, f}, n); err != nil {
		return "", err
	}
	st, err := f.Stat()
	if err != nil || st.Size() != n {
		return "", errors.New("导出期间磁盘大小已变化")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func export(ctx context.Context, src Source, w io.Writer, convert convertFunc) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !src.Stopped {
		return errors.New("仅能在实例完全关机后导出")
	}
	if len(src.External) > 0 {
		return errors.New("检测到未纳管的外接盘或共享，无法将其纳入整机包，请先分离并单独备份")
	}
	if len(src.Disks) < 1 || len(src.Disks) > maxDisks || !validID.MatchString(src.ID) || !validSettings(src.Settings) {
		return errManifest
	}
	m := Manifest{Version: 1, Arch: "x86_64", CreatedAt: time.Now().UTC(), SourceID: src.ID,
		Settings: src.Settings, RequiresNetworkReview: true}
	// A duplicated input would make an omitted data disk look present.
	seen := map[string]bool{}
	if src.EFIPath != "" {
		p, err := filepath.Abs(src.EFIPath)
		if err != nil {
			return err
		}
		seen[p] = true
	}
	var files []*os.File
	var total int64
	for i, disk := range src.Disks {
		if err := ctx.Err(); err != nil {
			return err
		}
		path, err := filepath.Abs(disk.Path)
		if err != nil {
			return err
		}
		if seen[path] {
			return errors.New("重复的磁盘或引导变量路径")
		}
		seen[path] = true
		f, n, err := openRegular(path)
		if err != nil {
			return err
		}
		defer f.Close()
		switch disk.Format {
		case "qcow2":
			// The virtual size at offset 24 allows a bound BEFORE conversion.
			var header [32]byte
			if _, err := io.ReadFull(f, header[:]); err != nil || string(header[:4]) != "QFI\xfb" {
				return errors.New("QCOW2 文件头无效")
			}
			virtual := int64(binary.BigEndian.Uint64(header[24:]))
			if !validDiskSize(virtual) || virtual > MaxDiskBytes-total {
				return errManifest
			}
			base := src.TempDir
			if base == "" {
				base = filepath.Dir(path)
			}
			base, err = filepath.Abs(base)
			if err != nil {
				return err
			}
			tmp, err := os.MkdirTemp(base, ".fnrb-")
			if err != nil {
				return err
			}
			defer os.RemoveAll(tmp)
			raw := filepath.Join(tmp, "flattened.raw")
			if err := convert(ctx, path, raw); err != nil {
				return err
			}
			f, n, err = openRegular(raw)
			if err != nil {
				return err
			}
			defer f.Close()
			if n != virtual {
				return errors.New("展开后的磁盘容量与原盘不符")
			}
		case "raw":
		default:
			return errors.New("只支持明确声明为 raw 或 qcow2 的受管磁盘")
		}
		if !validDiskSize(n) || n > MaxDiskBytes-total {
			return errManifest
		}
		total += n
		files = append(files, f)
		m.Files = append(m.Files, File{Name: diskName(i), Size: n})
	}
	if src.EFIPath != "" {
		f, n, err := openRegular(src.EFIPath)
		if err != nil {
			return err
		}
		defer f.Close()
		if n < 1 || n > maxEFIBytes {
			return errManifest
		}
		files = append(files, f)
		m.Files = append(m.Files, File{Name: "efi.vars", Size: n})
	}
	for i, f := range files {
		sum, err := digest(ctx, f, m.Files[i].Size, io.Discard)
		if err != nil {
			return err
		}
		m.Files[i].SHA256 = sum
	}
	b, err := encodeManifest(&m)
	if err != nil {
		return err
	}

	z, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	tw := tar.NewWriter(z)
	if err := writeMember(tw, "manifest.json", b); err != nil {
		return err
	}
	if err := writeMember(tw, "SHA256SUMS", checksumFile(&m, b)); err != nil {
		return err
	}
	for i, f := range files {
		meta := m.Files[i]
		if err := fileHeader(tw, meta.Name, meta.Size); err != nil {
			return err
		}
		sum, err := digest(ctx, f, meta.Size, tw)
		if err != nil {
			return err
		}
		if sum != meta.SHA256 {
			return errors.New("导出期间磁盘内容已变化，请重新关机备份")
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return z.Close()
}
