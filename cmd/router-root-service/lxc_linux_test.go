package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuestConfigWriteRejectsSymlinkedParents(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc", "config"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := writeGuestFile(root, "etc/config/network", []byte("config interface 'lan'\n")); err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(filepath.Join(root, "etc", "config", "network"))
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		t.Fatalf("unexpected config file: %v %v", st, err)
	}
	// Replace etc with a symlink to a directory outside the guest root.
	outside := t.TempDir()
	if err := os.RemoveAll(filepath.Join(root, "etc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "etc")); err != nil {
		t.Fatal(err)
	}
	if err := writeGuestFile(root, "etc/config/network", []byte("x")); err == nil {
		t.Fatal("wrote through a symlinked parent")
	}
	if _, err := os.Lstat(filepath.Join(outside, "config", "network")); !os.IsNotExist(err) {
		t.Fatal("host path was modified")
	}
	for _, rel := range []string{"../escape", "/etc/passwd", "etc/../x", "./etc/config/network"} {
		if err := writeGuestFile(root, rel, []byte("x")); err == nil {
			t.Fatalf("accepted unsafe path %q", rel)
		}
	}
}

func TestX86ReleaseMarkers(t *testing.T) {
	valid := "DISTRIB_ID='OpenWrt'\nDISTRIB_TARGET='x86/64'\nDISTRIB_ARCH='x86_64'\n"
	if !x86Release([]byte(valid)) || !x86Release([]byte(strings.Replace(valid, "OpenWrt", "iStoreOS", 1))) {
		t.Fatal("valid release markers rejected")
	}
	for _, bad := range []string{
		"",
		strings.Replace(valid, "x86/64", "x86/32", 1),
		strings.Replace(valid, "x86_64", "arm64", 1),
		strings.Replace(valid, "OpenWrt", "Debian", 1),
		valid + "DISTRIB_ARCH='x86_64'\n",
		valid + "\x00",
	} {
		if x86Release([]byte(bad)) {
			t.Fatalf("accepted invalid release markers %q", bad)
		}
	}
}

func TestVerifyExtractedRootFSRequiresFiles(t *testing.T) {
	root := t.TempDir()
	if err := writeGuestFile(root, "etc/openwrt_release", []byte("DISTRIB_ID='OpenWrt'\nDISTRIB_TARGET='x86/64'\nDISTRIB_ARCH='x86_64'\n")); err != nil {
		t.Fatal(err)
	}
	if err := verifyExtractedRootFS(root); err == nil {
		t.Fatal("accepted rootfs without shell/init")
	}
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sbin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "bin", "sh"), []byte("x"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sbin", "init"), []byte("x"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := verifyExtractedRootFS(root); err != nil {
		t.Fatal(err)
	}
}
