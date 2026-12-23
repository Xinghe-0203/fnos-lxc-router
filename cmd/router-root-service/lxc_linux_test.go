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

func TestLXCStateWithPID(t *testing.T) {
	for _, v := range []struct {
		raw, state string
		pid        int
	}{
		{"State:          RUNNING\nPID:            1234\n", "running", 1234},
		{"State: STOPPED\nPID: -1", "stopped", 0},
		{"State: RUNNING\nPID: unknown", "running", 0},
		{"PID: 1234", "unknown", 0},
	} {
		if state, pid := parseStatePID(v.raw); state != v.state || pid != v.pid {
			t.Errorf("state=%s pid=%d", state, pid)
		}
	}
}

func TestBootLogMarkerAndRemoval(t *testing.T) {
	dir := t.TempDir()
	path := "rootfs/etc/fnos-boot.log"
	for _, tc := range []struct {
		raw  string
		done bool
	}{
		{"rcS finished", false}, {"not boot driver: rcS finished", false},
		{"startup warnings\nboot driver: rcS finished\n", true},
	} {
		if writeGuestFile(dir, path, []byte(tc.raw)) != nil || guestBootDone(dir) != tc.done {
			t.Fatal(tc)
		}
	}
	if clearBootLog(dir) != nil || guestBootDone(dir) || clearBootLog(dir) != nil {
		t.Fatal("stale marker")
	}
	external := t.TempDir()
	sentinel := filepath.Join(external, "fnos-boot.log")
	if os.WriteFile(sentinel, []byte("boot driver: rcS finished\n"), 0600) != nil {
		t.Fatal("fixture")
	}
	etc := filepath.Join(dir, "rootfs", "etc")
	if os.Rename(etc, etc+"-old") != nil || os.Symlink(external, etc) != nil {
		t.Fatal("fixture")
	}
	if guestBootDone(dir) || clearBootLog(dir) == nil {
		t.Fatal("followed guest link")
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatal("modified outside file")
	}
}

func TestOpenClashDetails(t *testing.T) {
	root := t.TempDir()
	check := func(core, setting string) {
		t.Helper()
		got, state := openClashDetails(root)
		if got != core || state != setting {
			t.Fatalf("got %q %q, want %q %q", got, state, core, setting)
		}
	}
	check("unknown", "unknown")
	write := func(config string) {
		t.Helper()
		if err := writeGuestFile(root, "etc/config/openclash", []byte("config openclash 'config'\n"+config)); err != nil {
			t.Fatal(err)
		}
	}
	write(" option enable '0'\nconfig server\n option enable '1'\n")
	check("missing", "disabled")
	write(" option enable '1'\n option small_flash_memory '1'")
	check("temporary", "enabled")
	write(" option enable 1\n option enable 0")
	check("unknown", "unknown")
	write(" option enable 1\n option small_flash_memory '0'")
	const path = "etc/openclash/core/clash_meta"
	if err := writeGuestFile(root, path, []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	check("invalid", "enabled")
	target := filepath.Join(root, path)
	if os.Chmod(target, 0755) != nil {
		t.Fatal("chmod")
	}
	check("present", "enabled")
	if os.Rename(target, target+".old") != nil || os.Symlink(target+".old", target) != nil {
		t.Fatal("link fixture")
	}
	check("unknown", "enabled")
}
