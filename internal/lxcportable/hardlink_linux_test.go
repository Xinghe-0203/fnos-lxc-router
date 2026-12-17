package lxcportable

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHardlinkColdRoundTrip(t *testing.T) {
	x := fixture(t)
	old, oldWire := x.export(t)
	body, err := json.Marshal(old)
	must(t, err)
	if bytes.Contains(body, []byte("hardLinks")) || old.Hardlinks != 0 {
		t.Fatal("legacy envelope changed")
	}
	_, err = x.store.Verify(t.Context(), bytes.NewReader(oldWire), x.pub)
	must(t, err)
	groups := [][]string{
		{"bin/sh", "bin/tiny", "usr/share/shell"},
		{"etc/openclash/config/test.yaml", "etc/openclash/别名", "usr/rules"},
		{"etc/openclash/空目录旁的文件", "empty"},
		{"usr/share/" + strings.Repeat("a", 130), "usr/share/recovered"},
		{"etc/openwrt_release", "etc/description"},
	}
	count := 0
	for _, g := range groups {
		for _, name := range g[1:] {
			must(t, os.Link(filepath.Join(x.src.root, g[0]), filepath.Join(x.src.root, name)))
			count++
		}
	}
	m, wire := x.export(t)
	if m.Hardlinks != count || m.Entries != old.Entries+count || m.DataBytes != old.DataBytes ||
		bytes.Count(wire, []byte(sampleData)) != 1 {
		t.Fatal("payload duplicated or missing", m)
	}
	reviewed, err := x.store.Verify(t.Context(), bytes.NewReader(wire), x.pub)
	must(t, err)
	if reviewed != m {
		t.Fatal("review changed")
	}
	must(t, x.restore(t, m, wire))
	root := filepath.Join(x.dst.private, m.SHA256, "rootfs")
	for _, g := range groups {
		orig, err := os.Lstat(filepath.Join(x.src.root, g[0]))
		must(t, err)
		first, err := os.Lstat(filepath.Join(root, g[0]))
		must(t, err)
		for _, name := range g {
			now, err := os.Lstat(filepath.Join(root, name))
			must(t, err)
			if !os.SameFile(now, first) || os.SameFile(now, orig) ||
				uint64(now.Sys().(*syscall.Stat_t).Nlink) != uint64(len(g)) || now.Mode() != orig.Mode() ||
				!now.ModTime().Equal(orig.ModTime()) {
				t.Fatal("group not restored", name)
			}
		}
	}
	x.src.root = root
	again, rev := x.export(t)
	if again != m || !bytes.Equal(rev, wire) {
		t.Fatal("canonical re-export differed")
	}
	noFiles(t, x.store.Dir)
}

func TestHardlinkSignedViolationsNeverReachReceiver(t *testing.T) {
	x := fixture(t)
	for _, name := range []string{"bin/shell", "usr/linked"} {
		must(t, os.Link(filepath.Join(x.src.root, "bin/sh"), filepath.Join(x.src.root, name)))
	}
	m, wire := x.export(t)
	raw := wire[len(wire)-int(m.TarBytes):]
	reject := func(t *testing.T, claim Manifest, data []byte) {
		t.Helper()
		bad := signed(t, x.key, claim, data, "")
		if _, err := x.store.Verify(t.Context(), bytes.NewReader(bad), x.pub); err == nil {
			t.Fatal("invalid signed bundle accepted")
		}
		if err := x.restore(t, claim, bad); err == nil || x.dst.calls != 0 {
			t.Fatal("invalid input reached receiver")
		}
	}
	for _, n := range []int{-1, 0, 1, m.Hardlinks + 1, m.Entries} {
		claim := m
		claim.Hardlinks = n
		reject(t, claim, raw)
	}
	for name, mutate := range map[string]func(*tar.Header){
		"root":         func(h *tar.Header) { h.Linkname = "." },
		"abs":          func(h *tar.Header) { h.Linkname = "/bin/sh" },
		"outside":      func(h *tar.Header) { h.Linkname = "../config" },
		"noncanonical": func(h *tar.Header) { h.Linkname = "bin/../bin/sh" },
		"symlink":      func(h *tar.Header) { h.Linkname = "sbin/init" },
		"directory":    func(h *tar.Header) { h.Linkname = "bin" },
		"chain":        func(h *tar.Header) { h.Linkname = "bin/shell" },
		"forward":      func(h *tar.Header) { h.Linkname = "usr/share/" + strings.Repeat("a", 130) },
		"self":         func(h *tar.Header) { h.Linkname = h.Name },
		"duplicate":    func(h *tar.Header) { h.Name = "bin/sh" },
		"mode":         func(h *tar.Header) { h.Mode = 0644 },
		"uid":          func(h *tar.Header) { h.Uid = 1 },
		"gid":          func(h *tar.Header) { h.Gid = 1 },
		"mtime":        func(h *tar.Header) { h.ModTime = h.ModTime.Add(time.Nanosecond) },
		"pax":          func(h *tar.Header) { h.PAXRecords = map[string]string{"SCHILY.xattr.user.alias": "no"} },
	} {
		t.Run(name, func(t *testing.T) {
			r := tar.NewReader(bytes.NewReader(raw))
			var buf bytes.Buffer
			w := tar.NewWriter(&buf)
			for {
				h, err := r.Next()
				if err == io.EOF {
					break
				}
				must(t, err)
				if h.Name == "usr/linked" {
					mutate(h)
				}
				must(t, w.WriteHeader(h))
				_, err = io.Copy(w, r)
				must(t, err)
			}
			must(t, w.Close())
			reject(t, m, buf.Bytes())
		})
	}
	noFiles(t, x.store.Dir)
	noFiles(t, x.dst.private)
}

func TestHardlinkNoDataOrLogicalExpansion(t *testing.T) {
	stamp := time.Unix(1600000000, 507)
	mk := func(name string, kind byte, size int64, target string) *tar.Header {
		return entry(name, kind, size, 0755, 0, 0, stamp, target)
	}
	var v inventory
	must(t, v.observe(mk(".", tar.TypeDir, 0, "")))
	must(t, v.observe(mk("a", tar.TypeReg, maxFile, "")))
	if err := v.observe(mk("b", tar.TypeLink, 1, "a")); !errors.Is(err, ErrTree) {
		t.Fatal("link carried data", err)
	}
	for _, name := range []string{"c", "d", "e"} {
		must(t, v.observe(mk(name, tar.TypeLink, 0, "a")))
	}
	if err := v.observe(mk("f", tar.TypeLink, 0, "a")); !errors.Is(err, ErrLimit) {
		t.Fatal("alias quota bypass", err)
	}
}

func TestHardlinkLANUnrelatedAliasesSurvive(t *testing.T) {
	x, c := lanFixture(t)
	must(t, os.Link(filepath.Join(x.src.root, "bin/sh"), filepath.Join(x.src.root, "usr/tool")))
	r, wire := reviewFixture(t, x, c)
	if r.Source.Hardlinks != 1 || r.inventory().Hardlinks != 1 {
		t.Fatal("lost aliases in LAN derivative")
	}
	must(t, x.store.restoreLAN(t.Context(), bytes.NewReader(wire), x.pub, r, c, x.dst, x.mapping))
	checkLANDisk(t, x, wire, r, c)
	root := filepath.Join(x.dst.private, r.UnsignedRootfsSHA256, "rootfs")
	a, e := os.Lstat(filepath.Join(root, "bin/sh"))
	must(t, e)
	b, e := os.Lstat(filepath.Join(root, "usr/tool"))
	must(t, e)
	if !os.SameFile(a, b) {
		t.Fatal("LAN conversion broke linkage")
	}
}

func TestHardlinkStageRejectsChangedOriginsAndExistingDestinations(t *testing.T) {
	for _, change := range []string{"ancestor-alias", "equal-copy", "external-alias", "existing-file", "existing-link", "canceled", "mount"} {
		t.Run(change, func(t *testing.T) {
			x := fixture(t)
			root := t.TempDir()
			d, e := os.Open(root)
			must(t, e)
			defer d.Close()
			mount, e := mountID(d)
			must(t, e)
			w := stageWriter{root: d, mount: mount, mapping: x.mapping, files: make(map[string]stagePin)}
			defer w.close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stamp := time.Unix(1700000000, 800)
			put := func(name string, kind byte, data, link string) error {
				return w.put(ctx, entry(name, kind, int64(len(data)), 0700, 0, 0, stamp, link), strings.NewReader(data), io.Discard)
			}
			must(t, put(".", tar.TypeDir, "", ""))
			must(t, put("a", tar.TypeDir, "", ""))
			must(t, put("a/data", tar.TypeReg, "fixture", ""))
			must(t, put("b", tar.TypeDir, "", ""))
			src := filepath.Join(root, "a/data")
			newName := filepath.Join(root, "b/link")
			external := filepath.Join(t.TempDir(), "outside")
			switch change {
			case "ancestor-alias":
				// Even though the final inode is unchanged, a symlink in place
				// of an original directory cannot be traversed.
				must(t, os.Rename(filepath.Dir(src), external))
				must(t, os.Symlink(external, filepath.Dir(src)))
				src = filepath.Join(external, "data")
			case "equal-copy":
				must(t, os.Rename(src, external))
				must(t, os.WriteFile(src, []byte("fixture"), 0700))
				must(t, os.Chtimes(src, stamp, stamp))
			case "external-alias":
				must(t, os.Link(src, external))
			case "existing-file":
				must(t, os.WriteFile(newName, []byte("keep"), 0600))
			case "existing-link":
				must(t, os.Symlink(external, newName))
			case "canceled":
				cancel()
			case "mount":
				w.mount++
			}
			before, e := os.Lstat(src)
			must(t, e)
			prev, err := os.Lstat(newName)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if err := put("b/link", tar.TypeLink, "", "a/data"); err == nil {
				t.Fatal("unsafe alias placed")
			}
			after, e := os.Lstat(src)
			must(t, e)
			if !unchanged(before, after) {
				t.Fatal("source modified")
			}
			got, err := os.Lstat(newName)
			if (prev == nil && !os.IsNotExist(err)) || (prev != nil && !unchanged(prev, got)) {
				t.Fatal("destination changed")
			}
		})
	}
}
