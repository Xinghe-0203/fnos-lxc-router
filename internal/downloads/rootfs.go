package downloads

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits are for a first-install router archive, not a migrated instance.
// The compressed file is separately bounded by MaxCompressedBytes.
const (
	rootMaxBytes    = 2 << 30 // tar including padding, metadata and file contents
	rootMaxFile     = 512 << 20
	rootMaxEntries  = 65536
	rootMaxNames    = 8 << 20
	rootMaxMetadata = 128 << 20 // total headers, extensions and inter-file padding
	rootMaxHeader   = 64 << 10  // one Next, including any hidden GNU/PAX records
)

// Limit both total decompression and each tar.Next call. Do not allow a
// metadata-only stream to evade the entry limit or starve cancellation.
type rootReader struct {
	ctx     context.Context
	r       io.Reader
	left    int64
	quota   int64
	nonzero bool
}

func (r *rootReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.r.Read(p[:min(int64(len(p)), r.left+1, r.quota+1)])
	if int64(n) > min(r.left, r.quota) {
		return 0, ErrSize
	}
	if !r.nonzero {
		for _, b := range p[:n] {
			if b != 0 {
				r.nonzero = true
				break
			}
		}
	}
	r.left -= int64(n)
	r.quota -= int64(n)
	return n, err
}

func checkRootFS(ctx context.Context, src io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	compressed := bufio.NewReader(src)
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return ErrRootFS
	}
	defer gz.Close()
	gz.Multistream(false)
	r := &rootReader{ctx: ctx, r: gz, left: rootMaxBytes}
	if err := scanRootFS(r); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, ErrSize) || errors.Is(err, ErrRootFS) {
			return err
		}
		return fmt.Errorf("%w：gzip 或 tar 不完整", ErrRootFS)
	}
	// Reaching the tar terminator alone does not verify gzip CRC and ISIZE.
	// Only aligned zero padding may follow it. No extra members or junk.
	r.quota = 1 << 20
	var block [512]byte
	for {
		_, err := io.ReadFull(r, block[:])
		if err == io.EOF {
			break
		}
		if err != nil || block != [512]byte{} {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%w：压缩包尾部损坏或包含多余数据", ErrRootFS)
		}
	}
	if _, err := compressed.ReadByte(); err != io.EOF {
		return fmt.Errorf("%w：只允许一个 gzip 数据流", ErrRootFS)
	}
	return ctx.Err()
}

type rootNode struct {
	kind byte
	link string
	elf  bool
}

func scanRootFS(r *rootReader) error {
	tr := tar.NewReader(r)
	nodes := make(map[string]rootNode)
	var release bool
	var padding, metadata int64
	names := 0
	for {
		r.quota, r.nonzero = rootMaxHeader, false
		h, err := tr.Next()
		if err == io.EOF {
			// archive/tar also accepts a missing or half-written terminator.
			if r.nonzero || rootMaxHeader-r.quota != padding+1024 {
				return ErrRootFS
			}
			break
		}
		if err != nil {
			return err
		}
		metadata += rootMaxHeader - r.quota
		names += len(h.Name) + len(h.Linkname)
		if len(nodes) >= rootMaxEntries || names > rootMaxNames || metadata > rootMaxMetadata ||
			h.Size > rootMaxFile || h.Size > r.left {
			return ErrSize
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
			if h.Name == "./" {
				name = "."
			}
		}
		_, duplicate := nodes[name]
		rootDir := (h.Name == "." || h.Name == "./") && h.Typeflag == tar.TypeDir
		if duplicate || !rootDir && !validGuestPath(name) {
			return fmt.Errorf("%w：tar 路径无效或重复", ErrRootFS)
		}
		if h.Size < 0 || h.Typeflag != tar.TypeReg && h.Size != 0 ||
			h.Typeflag != tar.TypeSymlink && h.Linkname != "" ||
			h.Uid < 0 || h.Uid > 65535 || h.Gid < 0 || h.Gid > 65535 ||
			h.Mode < 0 || h.Mode&^01777 != 0 {
			return fmt.Errorf("%w：条目权限、属主或长度异常", ErrRootFS)
		}
		for k := range h.PAXRecords {
			switch k {
			case "path", "linkpath", "mtime", "atime", "ctime":
			default: // no sparse maps, capabilities, ACLs or other extensions
				return fmt.Errorf("%w：不支持的 tar 扩展属性", ErrRootFS)
			}
		}
		node := rootNode{kind: h.Typeflag}
		r.quota = h.Size
		padding = -h.Size & 511
		switch h.Typeflag {
		case tar.TypeDir:
		case tar.TypeSymlink:
			node.link = guestTarget(name, h.Linkname)
			if node.link == "" {
				return fmt.Errorf("%w：软链接目标无效", ErrRootFS)
			}
		case tar.TypeReg:
			if name == "etc/openwrt_release" {
				if h.Size > 16<<10 {
					return ErrSize
				}
				data, err := io.ReadAll(tr)
				if err != nil {
					return err
				}
				release = x86Release(data)
			} else if h.Mode&0111 != 0 && h.Size >= 64 {
				var buf [20]byte
				if _, err := io.ReadFull(tr, buf[:]); err != nil {
					return err
				}
				typ := binary.LittleEndian.Uint16(buf[16:])
				node.elf = string(buf[:7]) == "\x7fELF\x02\x01\x01" &&
					(typ == 2 || typ == 3) && binary.LittleEndian.Uint16(buf[18:]) == 62
			}
			if _, err := io.Copy(io.Discard, tr); err != nil {
				return err
			}
		default: // no devices, FIFOs, hard links, sparse or global records
			return fmt.Errorf("%w：仅允许普通文件、目录和软链接", ErrRootFS)
		}
		// A small PAX path can refer to storage for a much larger record.
		nodes[strings.Clone(name)] = node
	}
	// Check both archive orders: neither a file nor a symlink can be
	// an ancestor of another member. Never follow a link on the host.
	for name, n := range nodes {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		for _, member := range []string{name, n.link} {
			for p := path.Dir(member); p != "."; p = path.Dir(p) {
				if parent, ok := nodes[p]; ok && parent.kind != tar.TypeDir {
					return fmt.Errorf("%w：条目或链接目标穿过文件或软链接", ErrRootFS)
				}
			}
		}
		for links := 0; n.kind == tar.TypeSymlink; links++ {
			if links >= 40 {
				return fmt.Errorf("%w：软链接循环或过深", ErrRootFS)
			}
			n = nodes[n.link] // virtual targets (e.g. /tmp/resolv.conf) may not exist yet
		}
		if (name == "bin/sh" || name == "sbin/init") && !n.elf {
			return fmt.Errorf("%w：启动文件或 Shell 不是 x86-64 可执行文件", ErrRootFS)
		}
	}
	if !release || nodes["bin/sh"].kind == 0 || nodes["sbin/init"].kind == 0 {
		return fmt.Errorf("%w：缺少 x86-64 OpenWrt 系列发行标识、启动文件或 Shell", ErrRootFS)
	}
	return nil
}

// iStoreOS ships WWAN / ModemManager vendor:product lookup files. Permit
// this literal Linux filename convention without accepting drive prefixes.
var guestUSBID = regexp.MustCompile(`^[[:xdigit:]]{4}:[[:xdigit:]]{4}$`)

func validGuestPath(s string) bool {
	if s == "" || s == "." || s == ".." || strings.HasPrefix(s, "../") || path.IsAbs(s) ||
		len(s) > 4096 || strings.Count(s, "/") >= 64 || path.Clean(s) != s || !utf8.ValidString(s) ||
		strings.Contains(s, "\\") || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return false
	}
	for _, part := range strings.Split(s, "/") {
		if len(part) > 255 || strings.Contains(part, ":") && !guestUSBID.MatchString(part) {
			return false
		}
	}
	return true
}

// Treat absolute links as guest paths, not host paths. Allow initial ../
// components inside the guest, never after a possibly linked component.
func guestTarget(name, link string) string {
	if len(link) > 4096 {
		return ""
	}
	base := path.Dir(name)
	if strings.HasPrefix(link, "/") {
		base, link = ".", link[1:]
	} else {
		link = strings.TrimPrefix(link, "./")
		for strings.HasPrefix(link, "../") {
			if base == "." {
				return ""
			}
			base, link = path.Dir(base), link[3:]
		}
	}
	if !validGuestPath(link) {
		return ""
	}
	target := path.Join(base, link)
	if !validGuestPath(target) {
		return ""
	}
	return target
}

// Parse only literal markers as data. Never source a guest release file.
func x86Release(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	var arch, target, id bool
	for _, line := range strings.Split(string(b), "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if len(val) >= 2 && (val[0] == '\'' || val[0] == '"') && val[0] == val[len(val)-1] {
			val = val[1 : len(val)-1]
		}
		switch key {
		case "DISTRIB_ID":
			if id || !strings.EqualFold(val, "OpenWrt") && !strings.EqualFold(val, "iStoreOS") {
				return false
			}
			id = true
		case "DISTRIB_ARCH":
			if arch || val != "x86_64" {
				return false
			}
			arch = true
		case "DISTRIB_TARGET":
			if target || val != "x86/64" {
				return false
			}
			target = true
		}
	}
	return id && arch && target
}
