package lxcportable

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/lxcattrs"
)

func attachUserAttr(t *testing.T, file, name string, data []byte) {
	t.Helper()
	err := syscall.Setxattr(file, name, data, 0)
	if err == syscall.EOPNOTSUPP || err == syscall.EPERM {
		t.Skip("test filesystem lacks user xattr support")
	}
	must(t, err)
}

func checkUserAttr(t *testing.T, file, name string, expected []byte) {
	t.Helper()
	b := make([]byte, len(expected)+1)
	n, err := syscall.Getxattr(file, name, b)
	must(t, err)
	if !bytes.Equal(b[:n], expected) {
		t.Fatal("annotation changed", name)
	}
}

func TestUserAttrsColdExactRoundTrip(t *testing.T) {
	x := fixture(t)
	old, orig := x.export(t)
	legacy, err := json.Marshal(old)
	must(t, err)
	if bytes.Contains(legacy, []byte("userAttrs")) || bytes.Contains(orig, []byte(lxcattrs.PAXKey)) {
		t.Fatal("legacy wire changed")
	}
	cfg := "etc/openclash/config/test.yaml"
	alias := "usr/config"
	must(t, os.Link(filepath.Join(x.src.root, cfg), filepath.Join(x.src.root, alias)))
	type attr struct {
		path, key string
		data      []byte
	}
	attrs := []attr{
		{".", "user.comment", []byte("root")},
		{"usr", "user.xdg.tags", []byte("标签")},
		{cfg, "user.tags", []byte{0, 0xff, 0, 10, 0}},
		{cfg, "user.comment", []byte{}},
		{"usr/share/" + strings.Repeat("a", 130), "user.mime_type", []byte("text/plain")},
		{"etc/openclash/空目录旁的文件", "user.description", bytes.Repeat([]byte{0xe3}, 2048)},
	}
	for _, a := range attrs {
		attachUserAttr(t, filepath.Join(x.src.root, a.path), a.key, a.data)
	}
	must(t, os.Chmod(filepath.Join(x.src.root, cfg), 0400))
	m, wire := x.export(t)
	if m.UserAttrs != len(attrs) || m.Hardlinks != 1 || m.Entries != old.Entries+1 || m.DataBytes != old.DataBytes || m.SHA256 == old.SHA256 {
		t.Fatal("wrong signed inventory", m)
	}
	actual, err := x.store.Verify(t.Context(), bytes.NewReader(wire), x.pub)
	must(t, err)
	if actual != m {
		t.Fatal("changed review")
	}
	measured, err := x.store.scanStopped(t.Context(), x.src, sampleID, io.Discard, x.local, privateRoot, nil)
	must(t, err)
	if measured != m {
		t.Fatal("attribute costs not measured")
	}
	changed := m
	changed.UserAttrs--
	if err := x.restore(t, changed, wire); err == nil || x.dst.calls > 0 {
		t.Fatal("changed approval reached receiver")
	}
	must(t, x.restore(t, m, wire))
	root := filepath.Join(x.dst.private, m.SHA256, "rootfs")
	for _, a := range attrs {
		checkUserAttr(t, filepath.Join(root, a.path), a.key, a.data)
		if a.path == cfg {
			checkUserAttr(t, filepath.Join(root, alias), a.key, a.data)
		}
	}
	x.src.root = root
	again, wireAgain := x.export(t)
	if again != m || !bytes.Equal(wire, wireAgain) {
		t.Fatal("re-export changed signed stream")
	}
	// Reordering the kernel name list should not alter canonical bytes.
	target := filepath.Join(root, cfg)
	must(t, os.Chmod(target, 0600))
	must(t, syscall.Removexattr(target, "user.tags"))
	attachUserAttr(t, target, "user.tags", []byte{0, 0xff, 0, 10, 0})
	must(t, os.Chmod(target, 0400))
	_, wireAgain = x.export(t)
	if !bytes.Equal(wire, wireAgain) {
		t.Fatal("equivalent attributes changed stream")
	}
	noFiles(t, x.store.Dir)
}

func TestSignedUserAttrsRejectBeforeReceiver(t *testing.T) {
	x := fixture(t)
	must(t, os.Link(filepath.Join(x.src.root, "bin/sh"), filepath.Join(x.src.root, "usr/alias")))
	m, wire := x.export(t)
	const good = `{"user.comment":"YQ=="}`
	for _, tc := range []struct {
		name, path, record string
		count              int
	}{
		{"symlink", "sbin/init", good, 1},
		{"hardlink", "usr/alias", good, 1},
		{"runtime-dir", "proc", good, 1},
		{"security", "bin/sh", `{"security.capability":"AQ=="}`, 1},
		{"ACL", "etc", `{"system.posix_acl_access":"AQ=="}`, 1},
		{"stray", "etc", `{"user.overlay.opaque":"eQ=="}`, 1},
		{"foreign", "etc", `{"user.unrecognized":"eQ=="}`, 1},
		{"duplicate", "etc", `{"user.tags":"","user.tags":""}`, 1},
		{"excess", "etc", strings.Repeat("A", 4609), 1},
		{"missing-count", "etc", good, 0},
		{"larger-count", "etc", good, 2},
		{"negative-count", "etc", good, -1},
		{"too-many", "etc", good, lxcattrs.MaxCount + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := tar.NewReader(bytes.NewReader(wire[len(wire)-int(m.TarBytes):]))
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			for {
				h, e := tr.Next()
				if e == io.EOF {
					break
				}
				must(t, e)
				if h.Name == tc.path {
					h.PAXRecords = map[string]string{lxcattrs.PAXKey: tc.record}
				}
				must(t, tw.WriteHeader(h))
				_, e = io.Copy(tw, tr)
				must(t, e)
			}
			must(t, tw.Close())
			claim := m
			claim.UserAttrs = tc.count
			claim.TarBytes = int64(buf.Len())
			sum := sha256.Sum256(buf.Bytes())
			claim.SHA256 = hex.EncodeToString(sum[:])
			bad := signed(t, x.key, claim, buf.Bytes(), "")
			if _, err := x.store.Verify(t.Context(), bytes.NewReader(bad), x.pub); err == nil {
				t.Fatal("unacceptable metadata verified")
			}
			if err := x.restore(t, claim, bad); err == nil || x.dst.calls > 0 {
				t.Fatal("invalid input reached receiver")
			}
		})
	}
	noFiles(t, x.store.Dir)
	noFiles(t, x.dst.private)
}

func TestUserAttrsRejectLossyOrHostInputs(t *testing.T) {
	for _, name := range []string{"parent", "scratch", "unlisted-root", "runtime", "oversize", "too-many-bytes"} {
		t.Run(name, func(t *testing.T) {
			x := fixture(t)
			switch name {
			case "parent":
				attachUserAttr(t, filepath.Dir(x.src.root), "user.comment", []byte("private"))
			case "scratch":
				attachUserAttr(t, x.store.Dir, "user.tags", []byte("private"))
			case "unlisted-root":
				attachUserAttr(t, x.src.root, "user.unknown", []byte("unsupported"))
			case "runtime":
				attachUserAttr(t, filepath.Join(x.src.root, "sys"), "user.tags", []byte("runtime"))
			case "oversize":
				attachUserAttr(t, filepath.Join(x.src.root, "etc"), "user.tags", make([]byte, 2049))
			case "too-many-bytes":
				attachUserAttr(t, x.src.root, "user.tags", make([]byte, 1536))
				attachUserAttr(t, x.src.root, "user.comment", make([]byte, 1536))
			}
			var out bytes.Buffer
			if _, err := x.store.export(t.Context(), x.src, sampleID, x.key, &out, x.local, privateRoot); err == nil || out.Len() > 0 {
				t.Fatal("unsafe metadata published")
			}
			noFiles(t, x.store.Dir)
		})
	}
}

func TestUserAttrsStaticLANIsolation(t *testing.T) {
	x, c := lanFixture(t)
	const data = "guest note"
	attachUserAttr(t, filepath.Join(x.src.root, "usr"), "user.tags", []byte(data))
	r, w := reviewFixture(t, x, c)
	if r.Source.UserAttrs != 1 || r.inventory().UserAttrs != 1 {
		t.Fatal("lost annotation inventory")
	}
	must(t, x.store.restoreLAN(t.Context(), bytes.NewReader(w), x.pub, r, c, x.dst, x.mapping))
	checkLANDisk(t, x, w, r, c)
	checkUserAttr(t, filepath.Join(x.dst.private, r.UnsignedRootfsSHA256, "rootfs/usr"), "user.tags", []byte(data))
	for _, p := range []string{"etc", "etc/config", networkFile, dhcpFile} {
		t.Run(p, func(t *testing.T) {
			x, c := lanFixture(t)
			attachUserAttr(t, filepath.Join(x.src.root, p), "user.comment", []byte(data))
			m, w := x.export(t)
			if _, err := x.store.ReviewLAN(t.Context(), bytes.NewReader(w), x.pub, m, c); err == nil {
				t.Fatal("metadata reached LAN rewrite")
			}
			var out bytes.Buffer
			if _, _, err := x.store.exportLAN(t.Context(), x.src, sampleID, x.key, &out, c.Source, x.local, privateRoot); err == nil || out.Len() > 0 {
				t.Fatal("metadata reached LAN evidence export")
			}
		})
	}
}
