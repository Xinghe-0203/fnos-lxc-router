// Package lxclinks verifies closed groups of hard-linked regular files in
// a single stopped, unmounted root. It never opens a regular file for data.
// The caller owns the lifecycle lock and the pinned root for the whole scan.
package lxclinks

import (
	"context"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	pathOnly = 0x200000 // Linux O_PATH
	dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
)

// MountID distinguishes a bind mount from other paths on the same device.
func MountID(f *os.File) (uint64, bool) {
	info, err := os.Open("/proc/self/fdinfo/" + strconv.FormatUint(uint64(f.Fd()), 10))
	if err != nil {
		return 0, false
	}
	defer info.Close()
	b, err := io.ReadAll(io.LimitReader(info, 4097))
	if err != nil || len(b) > 4096 {
		return 0, false
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if val, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(val), 10, 64)
			return n, err == nil && n > 0
		}
	}
	return 0, false
}

type inode struct{ dev, ino uint64 }
type group struct {
	stat  syscall.Stat_t
	count uint64
	first string
}
type member struct {
	group *group
	seen  bool
}

// Tracker is single-use. Only trees that actually contain hard links pay
// for the metadata census and its closing recheck. Both walks are bounded
// independently of the data scanner. No file data or open file list is kept.
type Tracker struct {
	members       map[string]member
	mount, device uint64
	left          int
}

func same(a, b *syscall.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Nlink == b.Nlink &&
		a.Uid == b.Uid && a.Gid == b.Gid && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

// Observe is called for each regular file in deterministic traversal order,
// BEFORE reading it. It returns the first archive name for subsequent links.
// No candidate group is read until every link count is accounted for inside
// the one root. Mount aliases must not be counted as independent entries.
func (t *Tracker) Observe(ctx context.Context, root *os.File, name string, f os.FileInfo) (string, bool) {
	st := f.Sys().(*syscall.Stat_t)
	if st.Nlink == 1 {
		_, known := t.members[name]
		return "", !known
	}
	if st.Nlink < 2 || ctx.Err() != nil {
		return "", false
	}
	if t.members == nil {
		t.members = make(map[string]member)
		all := make(map[inode]*group)
		if !t.census(ctx, root, func(path string, s *syscall.Stat_t) bool {
			key := inode{uint64(s.Dev), uint64(s.Ino)}
			g := all[key]
			if g == nil {
				g = &group{stat: *s}
				all[key] = g
			}
			if _, exists := t.members[path]; exists || !same(&g.stat, s) {
				return false
			}
			g.count++
			t.members[path] = member{group: g}
			return g.count <= uint64(s.Nlink)
		}) {
			return "", false
		}
		for _, g := range all {
			if g.count != uint64(g.stat.Nlink) {
				return "", false
			}
		}
		t.left = len(t.members)
	}
	m, ok := t.members[name]
	if !ok || m.seen || !same(st, &m.group.stat) {
		return "", false
	}
	m.seen = true
	t.members[name] = m
	t.left--
	prev := m.group.first
	if prev == "" {
		m.group.first = name
	}
	return prev, true
}

// Complete rejects aliases lost, gained or replaced during the scan,
// including an out-of-tree name added after the last file was read.
func (t *Tracker) Complete(ctx context.Context, root *os.File) bool {
	if t.members == nil {
		return true
	}
	return t.left == 0 && t.census(ctx, root, func(path string, s *syscall.Stat_t) bool {
		m, ok := t.members[path]
		if !ok || !m.seen || !same(&m.group.stat, s) {
			return false
		}
		delete(t.members, path)
		return true
	}) && len(t.members) == 0 && ctx.Err() == nil
}

func (t *Tracker) census(ctx context.Context, root *os.File, observe func(string, *syscall.Stat_t) bool) bool {
	info, err := root.Stat()
	mount, ok := MountID(root)
	if err != nil || !info.IsDir() || !ok {
		return false
	}
	device := uint64(info.Sys().(*syscall.Stat_t).Dev)
	if t.mount != 0 && (t.mount != mount || t.device != device) {
		return false
	}
	t.mount, t.device = mount, device
	nodes, budget := 100000-1, (16<<20)-1
	var walk func(*os.File, string, int) bool
	walk = func(pinned *os.File, prefix string, depth int) bool {
		if depth > 64 || ctx.Err() != nil {
			return false
		}
		// Use a separate file description; never move the caller's offset.
		fd, err := syscall.Openat(int(pinned.Fd()), ".", dirFlags, 0)
		if err != nil {
			return false
		}
		d := os.NewFile(uintptr(fd), "census-dir")
		defer d.Close()
		for {
			names, err := d.Readdirnames(128)
			if err != nil && err != io.EOF {
				return false
			}
			for _, name := range names {
				nodes--
				path := prefix + name
				budget -= len(path)
				if ctx.Err() != nil || nodes < 0 || budget < 0 || depth >= 64 || len(path) > 4096 || name == "." || name == ".." || strings.Contains(name, "/") {
					return false
				}
				fd, e := syscall.Openat(int(d.Fd()), name, pathOnly|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
				if e != nil {
					return false
				}
				child := os.NewFile(uintptr(fd), "census-entry")
				f, e := child.Stat()
				valid := e == nil && uint64(f.Sys().(*syscall.Stat_t).Dev) == device
				if valid && (f.IsDir() || f.Sys().(*syscall.Stat_t).Nlink != 1) {
					id, ok := MountID(child)
					valid = ok && id == mount
					if valid && f.IsDir() {
						valid = walk(child, path+"/", depth+1)
					} else if valid {
						st := f.Sys().(*syscall.Stat_t)
						valid = f.Mode().IsRegular() && st.Nlink > 1 && observe(path, st)
					}
				}
				child.Close()
				if !valid {
					return false
				}
			}
			if err == io.EOF {
				return true
			}
		}
	}
	return walk(root, "", 0)
}
