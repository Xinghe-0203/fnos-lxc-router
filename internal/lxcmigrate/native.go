package lxcmigrate

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"io"
	"path"
	"strings"
)

// Inspect only framing, member names/types and inventory coverage. Never
// extract guest files or treat the native YAML as trusted host instructions.
// Incus remains responsible for its config, UID maps, ACLs and extended attrs.
func inspect(ctx context.Context, raw io.Reader, m Manifest, limit int64) (int64, error) {
	compressed := bufio.NewReader(contextReader{ctx, raw})
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return 0, errNative
	}
	defer gz.Close()
	gz.Multistream(false)
	bounded := &io.LimitedReader{R: contextReader{ctx, gz}, N: limit + 1}
	tr := tar.NewReader(bounded)
	tree := nativeTree(m)
	var previous int64
	for {
		before := bounded.N
		h, err := tr.Next()
		if err == io.EOF {
			// archive/tar also returns EOF when one or both end blocks are
			// missing. Native Incus exports must have both, followed by a
			// verified gzip trailer and no second member or hidden body.
			if before-bounded.N != padding(previous)+1024 || !end(bounded) || !end(compressed) {
				return 0, errNative
			}
			break
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if bounded.N == 0 || (h != nil && h.Size >= bounded.N) {
			return 0, errLimit
		}
		if err != nil || !tree.admit(h) {
			return 0, errNative
		}
		if n, err := io.Copy(io.Discard, tr); err != nil || n != h.Size {
			return 0, errNative
		}
		previous = h.Size
	}
	if bounded.N <= 0 || len(tree.required) != 0 || !tree.hasRootFile {
		return 0, errNative
	}
	if len(tree.emptySnapshots) != 0 {
		return 0, ErrEmptySnapshot
	}
	return limit + 1 - bounded.N, ctx.Err()
}

const (
	maxMembers    = 1 << 18
	maxPathBytes  = 4096
	maxNamesBytes = 16 << 20
	maxIndexBytes = 1 << 20
)

type inventoryTree struct {
	seen           map[string]byte
	roots          map[string]bool
	required       map[string]bool
	nameBytes      int
	hasRootFile    bool
	emptySnapshots map[string]bool
}

func nativeTree(m Manifest) *inventoryTree {
	t := &inventoryTree{
		seen:           map[string]byte{},
		emptySnapshots: make(map[string]bool, len(m.Snapshots)),
		roots:          map[string]bool{"backup/container": true},
		required: map[string]bool{
			"backup/index.yaml":            true,
			"backup/container/backup.yaml": true,
			"backup/container/rootfs":      true,
		},
	}
	for _, n := range m.Snapshots {
		root := "backup/snapshots/" + n
		t.roots[root], t.required[root+"/rootfs"] = true, true
		t.emptySnapshots[n] = true
	}
	for _, d := range m.Mounts {
		root := "backup/" + d.Device + "/volume"
		t.roots[root], t.required[root] = true, true
		for _, n := range m.Snapshots {
			snap := "backup/" + d.Device + "/volume-snapshots/" + n
			t.roots[snap], t.required[snap] = true, true
		}
	}
	return t
}

func (t *inventoryTree) admit(h *tar.Header) bool {
	p := h.Name
	if h.Typeflag == tar.TypeDir {
		p = strings.TrimSuffix(p, "/")
	}
	t.nameBytes += len(p)
	if len(p) > maxPathBytes || len(h.Linkname) > maxPathBytes || len(t.seen) >= maxMembers || t.nameBytes > maxNamesBytes ||
		!strings.HasPrefix(p, "backup/") || path.Clean(p) != p || strings.ContainsAny(p, "\x00\\") || t.seen[p] != 0 {
		return false
	}
	for k := range h.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return false
		}
	}
	if p == "backup/index.yaml" || p == "backup/container/backup.yaml" {
		if p != "backup/index.yaml" && t.seen[path.Dir(p)] != tar.TypeDir {
			return false
		}
		if h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > maxIndexBytes {
			return false
		}
	} else {
		// A native writer walks each volume top-down. An entry therefore
		// cannot traverse a symlink, implicit path, or a different volume.
		if !t.roots[p] && t.seen[path.Dir(p)] != tar.TypeDir {
			return false
		}
		if (t.roots[p] || t.required[p]) && h.Typeflag != tar.TypeDir {
			return false
		}
		if h.Typeflag != tar.TypeReg && h.Size != 0 {
			return false
		}
		switch h.Typeflag {
		case tar.TypeReg:
			if strings.HasPrefix(p, "backup/container/rootfs/") {
				t.hasRootFile = true
			} else if tail, ok := strings.CutPrefix(p, "backup/snapshots/"); ok {
				// A non-optimized system snapshot is a separate full tree.
				// Metadata or a populated custom volume cannot stand in for it.
				name, rel, _ := strings.Cut(tail, "/")
				if strings.HasPrefix(rel, "rootfs/") {
					delete(t.emptySnapshots, name)
				}
			}
		case tar.TypeDir:
		case tar.TypeSymlink:
			// Absolute and relative symlinks are normal in a Linux guest.
			// Keep them opaque; they are never followed by this package.
			if h.Linkname == "" {
				return false
			}
		case tar.TypeLink:
			if t.seen[h.Linkname] != tar.TypeReg {
				return false
			}
			root := p
			for !t.roots[root] {
				if root == "." || root == "/" {
					return false
				}
				root = path.Dir(root)
			}
			if root == "backup/container" || strings.HasPrefix(root, "backup/snapshots/") {
				root += "/rootfs"
				if !strings.HasPrefix(p, root+"/") {
					return false
				}
			}
			if !strings.HasPrefix(h.Linkname, root+"/") {
				return false
			}
		default:
			return false
		}
	}
	delete(t.required, p)
	// A short PAX path can share a backing string with a very large xattr.
	// Retain only the accounted path bytes for duplicate detection.
	t.seen[strings.Clone(p)] = h.Typeflag
	return true
}
