package lxcattrs

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestUserAttrLimitsAndCanonicalEncoding(t *testing.T) {
	const sample = `{"user.comment":"YQ==","user.tags":""}`
	a, n, ok := decode(sample)
	if !ok || n != len("user.commentuser.tags")+1 || string(a["user.comment"]) != "a" || a["user.tags"] == nil {
		t.Fatal("opaque and empty values not distinguished from absent")
	}
	b := Budget{bytes: maxTotal - n, Count: MaxCount - 2}
	if !b.Add(sample) || b.bytes != maxTotal || b.Count != MaxCount {
		t.Fatal("exact budget failed")
	}
	for _, v := range []Budget{{Count: MaxCount - 1}, {bytes: maxTotal - n + 1}} {
		prev := v
		if v.Add(sample) || v != prev {
			t.Fatal("budget exceeded or consumed on failure")
		}
	}
	encode := func(a attributes) string {
		t.Helper()
		b, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	limit := attributes{"user.comment": make([]byte, maxValue), "user.tags": make([]byte, maxNode-len("user.commentuser.tags")-maxValue)}
	if _, got, ok := decode(encode(limit)); !ok || got != maxNode {
		t.Fatal("per-node limit failed")
	}
	limit["user.tags"] = append(limit["user.tags"], 0)
	for _, bad := range []string{
		"", "null", "{}", "[]", " " + sample, sample + " ", strings.Repeat("x", maxEncoded+1),
		`{"user.comment":null}`, `{"user.comment":[0]}`, `{"user.tags":"YQ==","user.tags":"YQ=="}`,
		`{"user.tags":"","user.comment":"YQ=="}`, `{"user.tags":"invalid!"}`, `{"user.tags":"YQ"}`,
		`{"user.tags":"YR=="}`, `{"user.tags":"YQ==\n"}`, `{"user.\u0074ags":""}`,
		encode(limit), encode(attributes{"user.tags": make([]byte, maxValue+1)}),
		encode(attributes{"user.comment": {}, "user.description": {}, "user.mime_type": {}, "user.tags": {},
			"user.xdg.comment": {}, "user.xdg.language": {}, "user.xdg.origin.url": {}, "user.xdg.referrer.url": {}, "user.xdg.tags": {}}),
	} {
		if _, _, ok := decode(bad); ok {
			t.Fatal("accepted invalid data")
		}
	}
	for _, k := range []string{"trusted.overlay.opaque", "security.capability", "security.selinux", "system.posix_acl_access", "system.posix_acl_default",
		"user.overlay.opaque", "user.fuseoverlayfs.override_stat", "user.DOSATTRIB", "user.", "user.xdg.unknown", "User.tags", "user.tags\x00", "user.tags.extra", "user.attr/../comment"} {
		if _, _, ok := decode(encode(attributes{k: {0}})); ok {
			t.Fatal("accepted forbidden metadata", k)
		}
	}
}

func TestUserAttrPinnedDescriptorOnly(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("not transferred"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setxattr(target, "user.tags", []byte("kept"), 0); err == syscall.EOPNOTSUPP || err == syscall.EPERM {
		t.Skip("test filesystem lacks user xattrs")
	} else if err != nil {
		t.Fatal(err)
	}
	held := filepath.Join(dir, "held")
	if err := os.Rename(p, held); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	const record = `{"user.comment":"AP8=","user.tags":""}`
	if !Create(f, record) || Create(f, `{"user.comment":"AQ=="}`) {
		t.Fatal("create or overwrite policy failed")
	}
	var buf [16]byte
	if n, err := syscall.Getxattr(held, "user.comment", buf[:]); err != nil || !bytes.Equal(buf[:n], []byte{0, 255}) {
		t.Fatal("wrong target or value", err)
	}
	if n, err := syscall.Getxattr(target, "user.tags", buf[:]); err != nil || string(buf[:n]) != "kept" {
		t.Fatal("symlink traversed", err)
	}
	if _, err := syscall.Getxattr(target, "user.comment", buf[:]); err != syscall.ENODATA {
		t.Fatal("alias modified outside inode")
	}
	if got, ok := Read(f); !ok || got != record {
		t.Fatal("not canonical")
	}
	other, err := os.CreateTemp(dir, "other")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err = os.Link(other.Name(), filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if Create(other, record) {
		t.Fatal("wrote metadata through alias")
	}
	if err := syscall.Setxattr(held, "user.unknown", []byte("ignored?"), 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := Read(f); ok {
		t.Fatal("dropped unknown annotation")
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := Read(f); ok {
		t.Fatal("closed descriptor accepted")
	}
}
