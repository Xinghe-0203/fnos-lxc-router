package lxcportable

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"fnos-router/internal/lxcattrs"
)

type node struct {
	typ            byte
	executable     bool
	link           string
	size, mtime    int64
	mode, uid, gid uint16
}
type inventory struct {
	nodes     map[string]node
	names     int
	bytes     int64 // stored payload, once per inode
	logical   int64 // charge every name against the existing data limit
	hardlinks int
	attrs     lxcattrs.Budget
	last      string
}

func validText(s string) bool {
	return len(s) > 0 && len(s) <= 4096 && utf8.ValidString(s) && !strings.Contains(s, "\\") && strings.IndexFunc(s, unicode.IsControl) < 0
}

func validName(s string) bool {
	if !validText(s) || !fs.ValidPath(s) || strings.Count(s, "/") >= 64 {
		return false
	}
	for part := range strings.SplitSeq(s, "/") {
		if len(part) > 255 {
			return false
		}
	}
	return true
}

// Absolute symlinks are kept as guest paths. Nothing here resolves them on
// the host. Relative links may contain ../ but may not climb above rootfs.
func guestTarget(name, target string) string {
	if !validText(target) {
		return ""
	}
	// Reject interior "..": lexical cleaning after an intermediate link
	// could give a different target from guest pathname resolution.
	seenPart := false
	for part := range strings.SplitSeq(target, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			if seenPart || path.IsAbs(target) {
				return ""
			}
		default:
			seenPart = true
		}
	}
	var dest string
	if path.IsAbs(target) {
		dest = strings.TrimPrefix(path.Clean(target), "/")
	} else {
		dest = path.Join(path.Dir(name), target)
	}
	if dest == "." || !validName(dest) {
		return ""
	}
	return dest
}

// A freshly constructed PAX header is the only representation we emit.
// Re-encoding and comparing bytes via SHA-256 also rejects hidden extensions,
// non-zero padding, missing tar terminators and extra trailing records.
func entry(name string, kind byte, size, mode int64, uid, gid int, modified time.Time, link string) *tar.Header {
	return &tar.Header{Format: tar.FormatPAX, Typeflag: kind, Name: name, Linkname: link, Mode: mode, Size: size, Uid: uid, Gid: gid, ModTime: modified.UTC()}
}

func (v *inventory) observe(h *tar.Header) error {
	v.names += len(h.Name) + len(h.Linkname)
	if len(v.nodes) >= maxEntries || v.names > maxNames || h.Size > maxFile || h.Size > maxData-v.bytes {
		return ErrLimit
	}
	if !validName(h.Name) || !h.ModTime.Equal(time.Unix(0, h.ModTime.UnixNano())) || h.Size < 0 || h.Uid < 0 || h.Uid > 65535 || h.Gid < 0 || h.Gid > 65535 ||
		h.Mode < 0 || h.Mode&^01777 != 0 || h.Typeflag != tar.TypeDir && h.Mode&01000 != 0 ||
		h.Typeflag != tar.TypeReg && h.Size != 0 || h.Typeflag != tar.TypeSymlink && h.Typeflag != tar.TypeLink && h.Linkname != "" {
		return ErrTree
	}
	if len(v.nodes) == 0 {
		if h.Name != "." || h.Typeflag != tar.TypeDir || h.Uid != 0 || h.Gid != 0 || h.Mode&01722 != 0700 {
			return ErrTree
		}
		v.nodes = make(map[string]node)
	} else {
		if h.Name == "." || v.nodes[path.Dir(h.Name)].typ != tar.TypeDir {
			return ErrTree
		}
		// Sort siblings by raw Linux name; visit every directory before its
		// children and before the next sibling, even if punctuation sorts early.
		key := strings.ReplaceAll(h.Name, "/", "\x00")
		if key <= v.last {
			return ErrTree
		}
		v.last = key
	}
	if _, exists := v.nodes[h.Name]; exists {
		return ErrTree
	}
	// A stopped disk must not contain mounted runtime trees or their contents.
	top, _, child := strings.Cut(h.Name, "/")
	if top == "proc" || top == "sys" || top == "dev" || top == "run" {
		if child || (h.Typeflag != tar.TypeDir && !(top == "run" && h.Typeflag == tar.TypeSymlink)) {
			return ErrTree
		}
	}
	if record, present := h.PAXRecords[lxcattrs.PAXKey]; present {
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir ||
			top == "proc" || top == "sys" || top == "dev" || top == "run" || !v.attrs.Add(record) {
			return ErrTree
		}
	}
	n := node{typ: h.Typeflag}
	switch h.Typeflag {
	case tar.TypeReg:
		v.bytes += h.Size
		n.size, n.mtime = h.Size, h.ModTime.UnixNano()
		n.mode, n.uid, n.gid = uint16(h.Mode), uint16(h.Uid), uint16(h.Gid)
		n.executable = h.Size > 0 && h.Mode&0111 != 0
	case tar.TypeLink:
		// Exact root-relative name only; never clean, resolve, or follow it.
		// Only the original data member may be referenced, never another alias.
		target, ok := v.nodes[h.Linkname]
		if !ok || target.typ != tar.TypeReg || target.mode != uint16(h.Mode) ||
			target.uid != uint16(h.Uid) || target.gid != uint16(h.Gid) || target.mtime != h.ModTime.UnixNano() {
			return ErrTree
		}
		n.size, n.executable = target.size, target.executable
		v.hardlinks++
	case tar.TypeDir:
	case tar.TypeSymlink:
		n.link = guestTarget(h.Name, h.Linkname)
		if n.link == "" || h.Mode != 0777 {
			return ErrTree
		}
	default:
		return ErrTree
	}
	if n.size > maxData-v.logical {
		return ErrLimit
	}
	v.logical += n.size
	if h.Name == "etc/openwrt_release" && (n.size == 0 || n.size > 16<<10) {
		return ErrTree
	}
	n.link = strings.Clone(n.link)
	v.nodes[strings.Clone(h.Name)] = n
	return nil
}
func (v *inventory) complete(ctx context.Context) error {
	if v.nodes["etc/openwrt_release"].size == 0 {
		return ErrTree
	}
	for _, name := range []string{"bin/sh", "sbin/init"} {
		n := v.nodes[name]
		for i := 0; n.typ == tar.TypeSymlink; i++ {
			if i >= 40 {
				return ErrTree
			}
			n = v.nodes[n.link]
		}
		if !n.executable {
			return ErrTree
		}
	}
	return ctx.Err()
}

// Cap bytes read by a single tar.Next, including hidden PAX records.
// Whole-stream limits alone do not bound metadata-only workloads.
type quotaReader struct {
	r    io.Reader
	left int64
}

func (q *quotaReader) Read(p []byte) (int, error) {
	if q.left <= 0 {
		return 0, ErrLimit
	}
	n, err := q.r.Read(p[:min(int64(len(p)), q.left)])
	q.left -= int64(n)
	return n, err
}

// treeWriter must feed exactly the original file data to canonical; readTree
// authenticates it before finish. Never publish from put or finish.
type treeWriter interface {
	put(context.Context, *tar.Header, io.Reader, io.Writer) error
	finish(context.Context) error
}

func readTree(ctx context.Context, f *os.File, m Manifest, stage treeWriter) error {
	q := &quotaReader{r: reader{ctx, io.NewSectionReader(f, 0, m.TarBytes)}}
	tr := tar.NewReader(q)
	hash := sha256.New()
	out := &sink{ctx, hash, m.TarBytes}
	canonical := tar.NewWriter(out)
	var tree inventory
	for {
		q.left = 32 << 10
		raw, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fail(ctx, ErrBundle)
		}
		h := entry(raw.Name, raw.Typeflag, raw.Size, raw.Mode, raw.Uid, raw.Gid, raw.ModTime, raw.Linkname)
		// Keep only the bounded, validated private extension. Any other
		// unrecognized PAX data will fail the canonical byte-for-byte check.
		if record, present := raw.PAXRecords[lxcattrs.PAXKey]; present {
			h.PAXRecords = map[string]string{lxcattrs.PAXKey: record}
		}
		if err = tree.observe(h); err != nil {
			return err
		}
		if len(tree.nodes) > m.Entries || tree.bytes > m.DataBytes || tree.hardlinks > m.Hardlinks || tree.attrs.Count > m.UserAttrs ||
			canonical.WriteHeader(h) != nil {
			return fail(ctx, ErrBundle)
		}
		q.left = h.Size
		if stage == nil {
			if _, err = io.CopyN(canonical, tr, h.Size); err != nil {
				return fail(ctx, ErrBundle)
			}
		} else if err = stage.put(ctx, h, tr, canonical); err != nil {
			return err
		}
	}
	if err := tree.complete(ctx); err != nil {
		return err
	}
	if len(tree.nodes) != m.Entries || tree.bytes != m.DataBytes || tree.hardlinks != m.Hardlinks || tree.attrs.Count != m.UserAttrs ||
		canonical.Close() != nil || out.left != 0 || hex.EncodeToString(hash.Sum(nil)) != m.SHA256 {
		return fail(ctx, ErrBundle)
	}
	if stage != nil {
		return stage.finish(ctx)
	}
	return ctx.Err()
}
