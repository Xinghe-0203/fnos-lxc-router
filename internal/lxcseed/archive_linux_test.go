package lxcseed

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

func simpleTree() tree {
	return tree{
		".": {"dir", 0755, nil}, "etc": {"dir", 0755, nil}, "tmp": {"dir", 0755, nil}, "bin": {"dir", 0755, nil},
		"bin/sh": {"link", 0777, []byte("busybox")}, "bin/busybox": {"file", 0755, []byte("data only")},
		"etc/resolv.conf": {"link", 0777, []byte("/tmp/resolv.conf")},
		"config":          {"link", 0777, []byte("etc")},
		"etc/absolute":    {"link", 0777, []byte("/bin/sh")},
		"etc/relative":    {"link", 0777, []byte("../bin/sh")},
	}
}

func TestGuestGraphIsLexical(t *testing.T) {
	good := simpleTree()
	if !validGraph(good) {
		t.Fatal("ordinary links rejected")
	}
	for name, link := range map[string]string{
		"loop": "loop", "dangling": "/tmp/manually-added", "bad": "./bin/sh", "escape": "../bin/sh",
		"alias": "/config/relative", "ancestor": "bin/sh/child",
		"etc/TZ": "/tmp/other", "backslash": "bin\\sh", "slash": "/", "nul": "bin/\x00sh",
		"empty": "", "duplicate": "bin//sh", "dot": "bin/./sh", "absolute": "/../bin/sh",
		"collapse": "config/../bin/sh", "etc/deep": "../../bin/sh", "etc/dash": "../-",
		"unicode": "bin/权", "very-long": strings.Repeat("a", 65),
	} {
		t.Run(name, func(t *testing.T) {
			tr := maps.Clone(good)
			tr[name] = node{"link", 0777, []byte(link)}
			if validGraph(tr) {
				t.Fatalf("accepted %q -> %q", name, link)
			}
		})
	}
	for _, name := range []string{"config/file", "bin/sh/owned", "bin/busybox/child", "missing/file", "../escape", "/host"} {
		tr := maps.Clone(good)
		tr[name] = node{"file", 0644, nil}
		if validGraph(tr) {
			t.Fatal("invalid parent", name)
		}
	}
	tr := maps.Clone(good)
	for i := 0; i < 41; i++ {
		dest := "bin/busybox"
		if i != 0 {
			dest = fmt.Sprintf("chain%d", i-1)
		}
		tr[fmt.Sprintf("chain%d", i)] = node{"link", 0777, []byte(dest)}
		if validGraph(tr) != (i < 40) {
			t.Fatal("depth", i)
		}
	}
	tr = maps.Clone(good)
	tr["x"] = node{"link", 0777, []byte("y")}
	tr["y"] = node{"link", 0777, []byte("x")}
	if validGraph(tr) {
		t.Fatal("cycle accepted")
	}
}

func reviewedHeader() tar.Header {
	return tar.Header{Name: "./etc/settings", Typeflag: tar.TypeReg, Mode: 0600, Size: 1, ModTime: time.Unix(modified, 0), Format: tar.FormatGNU}
}

func TestStrictTarShape(t *testing.T) {
	valid := reviewedHeader()
	left := 1
	tr := simpleTree()
	must(t, add(tr, &valid, bytes.NewReader([]byte{'x'}), &left))
	if left != 0 || !bytes.Equal(tr["etc/settings"].data, []byte("x")) {
		t.Fatal("file not consumed")
	}
	for name, change := range map[string]func(*tar.Header){
		"hardlink":      func(h *tar.Header) { h.Typeflag = tar.TypeLink; h.Linkname = "bin/sh"; h.Size = 0 },
		"sparse":        func(h *tar.Header) { h.Typeflag = tar.TypeGNUSparse; h.Size = 0 },
		"fifo":          func(h *tar.Header) { h.Typeflag = tar.TypeFifo; h.Size = 0 },
		"device":        func(h *tar.Header) { h.Typeflag = tar.TypeChar; h.Size = 0 },
		"block":         func(h *tar.Header) { h.Typeflag = tar.TypeBlock; h.Size = 0 },
		"unknown":       func(h *tar.Header) { h.Typeflag = 'Q'; h.Size = 0 },
		"dir-data":      func(h *tar.Header) { h.Typeflag = tar.TypeDir; h.Name = "./etc/d/"; h.Mode = 0755 },
		"dir-mode":      func(h *tar.Header) { h.Typeflag = tar.TypeDir; h.Name = "./etc/d/"; h.Mode = 0777; h.Size = 0 },
		"dir-end":       func(h *tar.Header) { h.Typeflag = tar.TypeDir; h.Mode = 0755; h.Size = 0 },
		"link-mode":     func(h *tar.Header) { h.Typeflag = tar.TypeSymlink; h.Linkname = "../bin/sh"; h.Size = 0 },
		"link-escape":   func(h *tar.Header) { h.Typeflag = tar.TypeSymlink; h.Linkname = "../../bin"; h.Mode = 0777; h.Size = 0 },
		"file-link":     func(h *tar.Header) { h.Linkname = "alias" },
		"setuid":        func(h *tar.Header) { h.Mode = 04755 },
		"setgid":        func(h *tar.Header) { h.Mode = 02755 },
		"writable":      func(h *tar.Header) { h.Mode = 0664 },
		"other":         func(h *tar.Header) { h.Mode = 0400 },
		"negative-size": func(h *tar.Header) { h.Size = -1 },
		"size":          func(h *tar.Header) { h.Size = maxFile + 1 },
		"truncated":     func(h *tar.Header) { h.Size = 2 },
		"uid":           func(h *tar.Header) { h.Uid = 1 },
		"gid":           func(h *tar.Header) { h.Gid = -1 },
		"uname":         func(h *tar.Header) { h.Uname = "root" },
		"mtime":         func(h *tar.Header) { h.ModTime = h.ModTime.Add(time.Nanosecond) },
		"pax":           func(h *tar.Header) { h.PAXRecords = map[string]string{"path": "arbitrary"} },
		"acl":           func(h *tar.Header) { h.Xattrs = map[string]string{"user.example": "x"} },
		"ustar":         func(h *tar.Header) { h.Format = tar.FormatUSTAR },
		"devmajor":      func(h *tar.Header) { h.Devmajor = 1 },
		"devminor":      func(h *tar.Header) { h.Devminor = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			h := reviewedHeader()
			change(&h)
			tr := simpleTree()
			left := maxContents
			if add(tr, &h, strings.NewReader("x"), &left) == nil || len(tr) != len(simpleTree()) {
				t.Fatal("unsafe header accepted")
			}
		})
	}
	for _, path := range []string{"./etc", "../a", "./../x", "././etc/x", "/etc/x", "./tmp//x", "./missing/f", "./config/x", "./bin/sh/x", "./bin/busybox/x", "./tmp/x/", "./proc/x", "./sys/x", "./dev/x", "./run/x", "./dev", "./tmp/bad\nword", "./\x00", "./drive:foo", "./" + strings.Repeat("x", 97)} {
		h := reviewedHeader()
		h.Name = path
		left := 2
		tr := simpleTree()
		for _, name := range []string{"proc", "sys", "dev", "run"} {
			tr[name] = node{"dir", 0755, nil}
		}
		if add(tr, &h, strings.NewReader("x"), &left) == nil {
			t.Fatal(path)
		}
	}
	header := reviewedHeader()
	left = 0
	if add(simpleTree(), &header, strings.NewReader("x"), &left) == nil {
		t.Fatal("aggregate quota exceeded")
	}
	many := tree{}
	for i := 0; i < entries; i++ {
		many[fmt.Sprintf("f%d", i)] = node{"file", 0644, nil}
	}
	left = maxContents
	if add(many, &header, strings.NewReader("x"), &left) == nil {
		t.Fatal("entry quota exceeded")
	}
}

func TestDecodeRefusesUnpinnedArchiveBeforeInflation(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("not a gzip"), make([]byte, compressedSize)} {
		if tr, e := decode(context.Background(), b); e != ErrSeed || tr != nil {
			t.Fatal("unapproved archive")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if tr, e := decode(ctx, nil); e != context.Canceled || tr != nil {
		t.Fatal("canceled archive")
	}
}

func TestDeterministicInventoryAndApproval(t *testing.T) {
	tr := simpleTree()
	ids := owner{100000, 200000}
	before := inventory(tr, ids)
	if inventory(maps.Clone(tr), ids) != before || inventory(tr, owner{}) == before {
		t.Fatal("map ordering or mapping not bound")
	}
	for _, replacement := range []node{{"file", 0600, []byte("data only")}, {"file", 0755, []byte("modified!")}, {"link", 0777, []byte("bin/sh")}} {
		altered := maps.Clone(tr)
		altered["bin/busybox"] = replacement
		if inventory(altered, ids) == before {
			t.Fatal("member change not bound")
		}
	}
	r := Recipe{Schema: schema, Derived: before}
	if (Recipe{}).Fingerprint() != "" {
		t.Fatal("zero receipt usable")
	}
	legacy := r
	legacy.Schema = "fnos-router/lxcseed/openwrt-25.12.6-x86-64/v1"
	if legacy.Fingerprint() != "" {
		t.Fatal("old recipe reinterpreted as a v2 approval")
	}
	for _, alter := range []func(*Recipe){
		func(r *Recipe) { r.TarSHA256 = "other" }, func(r *Recipe) { r.SourceSHA256 = "other" },
		func(r *Recipe) { r.Original.Links++ }, func(r *Recipe) { r.Derived.Files++ },
		func(r *Recipe) { r.UIDBase++ }, func(r *Recipe) { r.GIDBase++ },
		func(r *Recipe) { r.ModifiedUnix++ }, func(r *Recipe) { r.MAC = "different" },
		func(r *Recipe) { r.AddressMode = "dhcp" }, func(r *Recipe) { r.Address = "different" },
		func(r *Recipe) { r.Gateway = "different" }, func(r *Recipe) { r.DNS[0] = "1.1.1.1" },
		func(r *Recipe) { r.Changes[1].Before.SHA256 = "other" }, func(r *Recipe) { r.Changes[2].After.Kind = "file" },
		func(r *Recipe) { r.Changes[3].Path = ntpStartupPath }, func(r *Recipe) { r.Changes[3].After.Kind = "link" },
	} {
		copy := r
		alter(&copy)
		if copy.Fingerprint() == r.Fingerprint() {
			t.Fatal("recipe inputs not bound")
		}
	}
}
