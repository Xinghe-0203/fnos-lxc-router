package lxclocal

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"

	"fnos-router/internal/lxcattrs"
	"fnos-router/internal/lxclinks"
	"fnos-router/internal/lxcsync"
)

const (
	maxNodes = 100000
	maxDepth = 64
	maxBytes = int64(4 << 30)
	maxFile  = int64(1 << 30)
)

func (c *Client) validRoot(f os.FileInfo, m Mapping) bool {
	return f.IsDir() && f.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky|0722) == 0700 && c.host.guestOwner(f) == m
}

func noAttrs(path string) bool {
	// Listxattr follows symlinks. Never inspect the target of a guest link on the host.
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return false
	}
	n, _, errno := syscall.Syscall(syscall.SYS_LLISTXATTR, uintptr(unsafe.Pointer(p)), 0, 0)
	return errno == 0 && n == 0
}

type treeEntry struct {
	Path                    string
	Mode                    os.FileMode
	Owner                   Mapping
	Size                    int64
	ModifiedSec, ModifiedNS int64
	Link                    string
	Content                 [32]byte
	UserAttrs               string `json:",omitempty"`
}

func validGuestName(s string) bool {
	return len(s) > 0 && len(s) <= 4096 && utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\r\n")
}
func (c *Client) tree(ctx context.Context, root string, m Mapping, original *seal) ([32]byte, error) {
	return c.scan(ctx, root, m, original, false)
}

func unchanged(a, b os.FileInfo) bool {
	if b == nil || !os.SameFile(a, b) {
		return false
	}
	x, y := a.Sys().(*syscall.Stat_t), b.Sys().(*syscall.Stat_t)
	return x.Uid == y.Uid && x.Gid == y.Gid && x.Size == y.Size && x.Mode == y.Mode && x.Mtim == y.Mtim && x.Ctim == y.Ctim && x.Nlink == y.Nlink
}
func (c *Client) scan(ctx context.Context, root string, m Mapping, original *seal, persist bool) ([32]byte, error) {
	var none [32]byte
	top, err := os.Lstat(root)
	if err != nil || !c.validRoot(top, m) || c.host.unmounted(root) != nil {
		return none, ErrOwnership
	}
	if original != nil && original.Root != node(top) {
		return none, ErrChanged
	}
	dev := node(top).Dev
	h := sha256.New()
	enc := json.NewEncoder(h)
	remaining, items, namesLeft := maxBytes, maxNodes, 16<<20
	executable := make(map[string]bool)
	links := make(map[string]string)
	release := false
	buf := make([]byte, 128<<10)
	var disk *os.File
	var aliases lxclinks.Tracker
	var attrs lxcattrs.Budget
	var pending lxcsync.Batch
	defer pending.Discard()
	var visit func(string, string, int) error
	visit = func(path, rel string, depth int) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		items--
		namesLeft -= len(rel)
		if namesLeft < 0 || items < 0 || depth > maxDepth || !validGuestName(rel) {
			return ErrOwnership
		}
		first, _, nested := strings.Cut(rel, "/")
		runtime := first == "dev" || first == "proc" || first == "sys" || first == "run"
		if runtime && nested {
			return ErrOwnership
		}
		f, err := os.Lstat(path)
		if err != nil || node(f).Dev != dev || f.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || f.Mode()&os.ModeSymlink != 0 && !noAttrs(path) {
			return ErrOwnership
		}
		if runtime && !f.IsDir() && !(first == "run" && f.Mode()&os.ModeSymlink != 0) {
			return ErrOwnership
		}
		owner := c.host.guestOwner(f)
		if owner.UIDBase-m.UIDBase >= 65536 || owner.GIDBase-m.GIDBase >= 65536 {
			return ErrOwnership
		}
		item := treeEntry{Path: rel, Mode: f.Mode(), Owner: owner, ModifiedSec: f.ModTime().Unix(), ModifiedNS: int64(f.ModTime().Nanosecond())}
		switch {
		case f.IsDir():
			d, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
			if err != nil {
				return ErrOwnership
			}
			defer func() {
				if d != nil {
					d.Close()
				}
			}()
			if rel == "." {
				disk = d
			}
			opened, err := d.Stat()
			if err != nil || !unchanged(f, opened) {
				return ErrChanged
			}
			record, valid := lxcattrs.Read(d)
			if !valid || record != "" && (runtime || !attrs.Add(record)) {
				return ErrOwnership
			}
			item.UserAttrs = record
			if err = enc.Encode(item); err != nil {
				return ErrOwnership
			}
			names, err := d.Readdirnames(items + 1)
			if (err != nil && err != io.EOF) || len(names) > items {
				return ErrOwnership
			}
			sort.Strings(names)
			for _, name := range names {
				// Pin every ancestor by directory descriptor. No guest-provided
				// link is resolved in the host namespace, even if a name changes.
				child := "/proc/self/fd/" + strconv.FormatUint(uint64(d.Fd()), 10) + "/" + name
				if err := visit(child, filepath.Join(rel, name), depth+1); err != nil {
					return err
				}
			}
			if rel == "." && !aliases.Complete(ctx, disk) {
				return ErrChanged
			}
			after, err := os.Lstat(path)
			if err != nil || !unchanged(f, after) {
				return ErrChanged
			}
			if persist {
				if rel == "." {
					if pending.Flush(ctx) != nil || d.Sync() != nil {
						return ErrChanged
					}
				} else {
					dir := d
					d = nil // The batch now owns this completed directory.
					if pending.Queue(ctx, dir) != nil {
						return ErrChanged
					}
				}
			}
			return nil
		case f.Mode()&os.ModeSymlink != 0:
			item.Link, err = os.Readlink(path)
			namesLeft -= len(item.Link)
			if namesLeft < 0 || err != nil || !validGuestName(item.Link) || f.Sys().(*syscall.Stat_t).Nlink != 1 {
				return ErrOwnership
			}
			links[rel] = item.Link
		case f.Mode().IsRegular():
			n := f.Size()
			if n < 0 || n > maxFile || n > remaining || f.Mode()&os.ModeSticky != 0 {
				return ErrOwnership
			}
			remaining -= n
			item.Size = n
			// Bind the topology into the existing seal: the first entry
			// carries content, subsequent regular files carry its exact name.
			// A tree without aliases retains its original seal byte for byte.
			first, ok := aliases.Observe(ctx, disk, rel, f)
			namesLeft -= len(first)
			if !ok || namesLeft < 0 {
				return ErrOwnership
			}
			if first != "" {
				item.Link = first
			} else {
				input, err := openRaw(path)
				if err != nil {
					return ErrOwnership
				}
				opened, err := input.Stat()
				if err != nil || !unchanged(f, opened) {
					input.Close()
					return ErrOwnership
				}
				record, valid := lxcattrs.Read(input)
				if !valid || record != "" && !attrs.Add(record) {
					input.Close()
					return ErrOwnership
				}
				item.UserAttrs = record
				content := sha256.New()
				got, err := io.CopyBuffer(content, io.LimitReader(contextInput{ctx, input}, n+1), buf)
				if err != nil || got != n {
					input.Close()
					return ErrOwnership
				}
				if persist {
					err = pending.Queue(ctx, input)
				} else {
					err = input.Close()
				}
				if err != nil {
					return ErrOwnership
				}
				copy(item.Content[:], content.Sum(nil))
			}
			if n > 0 && f.Mode()&0111 != 0 {
				executable[rel] = true
			}
			if rel == "etc/openwrt_release" && n > 0 && n <= 16384 {
				release = true
			}
		default:
			return ErrOwnership
		}
		after, err := os.Lstat(path)
		if err != nil || !unchanged(f, after) {
			return ErrChanged
		}
		return enc.Encode(item)
	}
	if err = visit(root, ".", 0); err != nil {
		return none, err
	}
	// Resolve only complete guest paths from indexed entries. Never let absolute
	// guest symlinks resolve on the host, and never follow directory aliases.
	resolves := func(path string) bool {
		for i := 0; i <= 40; i++ {
			if executable[path] {
				return true
			}
			target, ok := links[path]
			if !ok {
				return false
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(path), target)
			}
			path = strings.TrimPrefix(filepath.Clean("/"+target), "/")
		}
		return false
	}
	if !release || !resolves("sbin/init") || !resolves("bin/sh") || c.host.unmounted(root) != nil {
		return none, ErrOwnership
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	if original != nil && original.Tree != digest {
		return none, ErrChanged
	}
	return digest, nil
}

type contextInput struct {
	ctx    context.Context
	reader io.Reader
}

func (i contextInput) Read(p []byte) (int, error) {
	if i.ctx.Err() != nil {
		return 0, i.ctx.Err()
	}
	return i.reader.Read(p)
}
