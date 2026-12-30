package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/lxcroot"
)

// Explicit integration test. Only a pinned rootfs and a minimal, self-exiting
// init are used. No managed store, OVS hooks, host NIC or real guest data.
func TestIsolatedLXCRecovery(t *testing.T) {
	if os.Getenv("FNOS_TEST_ISOLATED_LXC") != "1" {
		t.Skip("requires opt-in isolated LXC and pinned OpenWrt image")
	}
	if os.Geteuid() != 0 {
		t.Fatal("LXC test requires a privileged test host")
	}
	image, err := os.Open(os.Getenv("FNOS_TEST_ROOTFS"))
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	work, err := os.MkdirTemp("/tmp", "fnos-isolated-")
	if err != nil {
		t.Fatal(err)
	}
	id := "router-" + randomSuffix()
	store := filepath.Join(work, "instances")
	out := filepath.Join(work, "snapshots")
	dir := filepath.Join(store, id)
	root := filepath.Join(dir, "rootfs")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	state := func() string {
		s, err := runFixed(ctx, toolPath("lxc-info"), "-P", store, "-n", id, "-s")
		if err != nil {
			return "unknown"
		}
		st, _ := parseStatePID(s)
		return st
	}
	started := false
	defer func() {
		if !started || state() == "stopped" {
			os.RemoveAll(work)
		} else {
			t.Errorf("verify temporary guest before cleanup: %s", work)
		}
	}()
	for _, d := range []string{root, out} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.Create(filepath.Join(work, "image"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sum := sha256.New()
	if _, err = io.Copy(io.MultiWriter(sum, f), io.LimitReader(image, 64<<20)); err != nil || fmt.Sprintf("%x", sum.Sum(nil)) != openWrtRootFSPin {
		t.Fatal("rootfs digest mismatch")
	}
	if _, err = f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	if err := extractRootFS(ctx, f, root); err != nil {
		t.Fatal(err)
	}
	if err := verifyExtractedRootFS(root); err != nil {
		t.Fatal(err)
	}
	spec := lxcroot.InstanceSpec{ID: id, Name: "restore-test", Bridge: "isolated", AddressMode: "dhcp", VCPUs: 1, MemoryMiB: 256, MAC: "02:11:22:33:44:55", ImageID: "openwrt-rootfs-x86-64"}
	network, err := validLXCNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeContainerFiles(dir, dir, spec, network); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"etc/fnos-router-boot": guestBoot, "etc/fnos-router-init": guestInit, "etc/init.d/rcS": guestRCS} {
		if err := writeGuestScript(root, name, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeGuestFile(root, "etc/config/network", []byte(originalNetwork)); err != nil {
		t.Fatal(err)
	}
	// Only the isolated configuration is passed to lxc-start. Do not
	// execute archived hooks. Run only the trusted device setup fixture
	// from this build before the test init, with no external network.
	isolated := filepath.Join(work, "isolated.conf")
	cfg := "lxc.rootfs.path = dir:" + root + "\nlxc.net.0.type = empty\nlxc.init.cmd = /proof-init\nlxc.tty.max = 0\nlxc.console.path = none\n"
	cfg += "lxc.autodev = 1\nlxc.mount.auto = proc:mixed\nlxc.hook.start = /proof-tun\n"
	if err := writeGuestScript(root, "proof-tun", []byte(guestTunHook(t))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(isolated, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeGuestScript(root, "proof-init", []byte(`#!/bin/sh
trap 'echo clean > /shutdown-proof; exit 0' TERM 30
if [ -c /dev/net/tun ] && (exec 3<>/dev/net/tun); then echo tun > /tun-proof; fi
cat /test-value > /boot-proof
for i in $(seq 1 60); do sleep 1; done
exit 1
`)); err != nil {
		t.Fatal(err)
	}
	write := func(value string) {
		if err := writeGuestFile(root, "test-value", []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	stopped := func() bool { return state() == "stopped" }
	cycle := func(want string) {
		// Even fallback lookups by name must see an empty network and no
		// host hooks. Restore the actual managed configuration only at rest.
		path := filepath.Join(dir, "config")
		managed, err := os.ReadFile(path)
		if err != nil || os.WriteFile(path, []byte(cfg), 0600) != nil {
			t.Fatal("cannot isolate LXC configuration")
		}
		defer func() {
			if stopped() && os.WriteFile(path, managed, 0600) != nil {
				t.Error("cannot restore fixture configuration")
			}
		}()
		for _, leaf := range []string{"boot-proof", "shutdown-proof", "tun-proof"} {
			if err := os.Remove(filepath.Join(root, leaf)); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
		started = true
		if msg, err := runFixed(ctx, toolPath("lxc-start"), "-f", isolated, "-P", store, "-n", id, "-d", "-o", filepath.Join(work, "test.log"), "-l", "WARN"); err != nil {
			log, _ := os.ReadFile(filepath.Join(work, "test.log"))
			t.Fatalf("isolated start: %s %s", msg, log)
		}
		for i := 0; i < 80; i++ {
			if b, _ := readGuestFile(root, "boot-proof", 32); string(b) == want {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if b, _ := readGuestFile(root, "boot-proof", 32); string(b) != want || state() != "running" {
			t.Fatal("guest did not see original data")
		}
		if b, _ := readGuestFile(root, "tun-proof", 32); string(b) != "tun\n" {
			t.Error("temporary guest could not open /dev/net/tun after startup")
		}
		if err := lxcroot.GracefulStop(ctx, store, id, state, func(child context.Context, args ...string) error {
			_, err := runFixed(child, toolPath("lxc-stop"), args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if b, _ := readGuestFile(root, "shutdown-proof", 32); strings.TrimSpace(string(b)) != "clean" {
			t.Fatal("missing shutdown proof")
		}
		t.Log("guest checked TUN, read saved bytes, processed shutdown signal and reached STOPPED")
	}
	write("saved")
	cycle("saved")
	archive, err := writeArchiveAt(ctx, store, id, out, 0, stopped)
	if err != nil {
		t.Fatal(err)
	}
	if digest, n, err := digestFile(ctx, filepath.Join(out, archive.Name)); err != nil || digest != archive.SHA256 || n != archive.Size {
		t.Fatal("archive digest mismatch")
	}
	// Read the first snapshot through the same page API used by the panel,
	// among enough newer entries to exceed the old 64 KiB response.
	past := time.Now().Add(-time.Hour)
	path := filepath.Join(out, archive.Name)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	for i := range 420 {
		name := fmt.Sprintf("%s-%d.tar.gz", id, 1700000000+i)
		if err := os.WriteFile(filepath.Join(out, name), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	page, err := listArchivePage(ctx, out, id, 22)
	if err != nil || page.Total != 421 || len(page.Items) != 1 || page.Items[0].Name != archive.Name {
		t.Fatalf("cannot select earliest snapshot: %v %v", page, err)
	}
	t.Log("selected oldest snapshot on page 22 of 421 entries")
	write("overwritten")
	rt := restoreTarget{store: store, snapshots: out, id: id, stopped: stopped, bridges: func(context.Context) ([]string, error) { return []string{"isolated"}, nil }, saveCurrent: func() (lxcroot.Archive, error) { return writeArchiveAt(ctx, store, id, out, 0, stopped) }}
	saved, err := rt.restore(ctx, page.Items[0].Name, archive.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	previous, _, err := extractArchive(ctx, filepath.Join(out, saved.Name), filepath.Join(work, "proof-backup"), saved.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := readGuestFile(previous, "rootfs/test-value", 128); err != nil || string(data) != "overwritten" {
		t.Fatal("pre-restore snapshot missing displaced data")
	}
	if err := checkManagedTree(dir, dir, spec); err != nil {
		t.Fatal(err)
	}
	t.Log("verified displaced guest data from automatic pre-restore snapshot")
	t.Logf("restored %d-byte verified snapshot after overwriting guest data", archive.Size)
	cycle("saved")
	if _, err := rt.restore(ctx, saved.Name, saved.SHA256); err != nil {
		t.Fatal(err)
	}
	cycle("overwritten")
	t.Log("restored automatic recovery point, verified displaced data after a third boot")
}
