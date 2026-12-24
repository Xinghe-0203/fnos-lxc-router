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
	cfg := "lxc.rootfs.path = dir:" + root + "\nlxc.net.0.type = empty\nlxc.init.cmd = /proof-init\nlxc.tty.max = 0\nlxc.console.path = none\n"
	if err := writeGuestFile(dir, "config", []byte(cfg)); err != nil {
		t.Fatal(err)
	}
	if err := writeGuestFile(dir, "meta.json", []byte(`{"id":"`+id+`","name":"restore-test","bridge":"isolated","addressMode":"dhcp","vcpus":1,"memoryMiB":256,"mac":"02:11:22:33:44:55","imageId":"openwrt-rootfs-x86-64"}`)); err != nil {
		t.Fatal(err)
	}
	if err := writeGuestScript(root, "proof-init", []byte(`#!/bin/sh
trap 'echo clean > /shutdown-proof; exit 0' TERM 30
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
	cycle := func() {
		for _, leaf := range []string{"boot-proof", "shutdown-proof"} {
			if err := os.Remove(filepath.Join(root, leaf)); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
		started = true
		if msg, err := runFixed(ctx, toolPath("lxc-start"), "-P", store, "-n", id, "-d", "-o", filepath.Join(work, "test.log"), "-l", "WARN"); err != nil {
			log, _ := os.ReadFile(filepath.Join(work, "test.log"))
			t.Fatalf("isolated start: %s %s", msg, log)
		}
		for i := 0; i < 80; i++ {
			if b, _ := readGuestFile(root, "boot-proof", 32); string(b) == "saved" {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if b, _ := readGuestFile(root, "boot-proof", 32); string(b) != "saved" || state() != "running" {
			t.Fatal("guest did not see original data")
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
		t.Log("guest read saved bytes, processed shutdown signal and reached STOPPED")
	}
	write("saved")
	cycle()
	archive, err := writeArchiveAt(ctx, store, id, out, 0, stopped)
	if err != nil {
		t.Fatal(err)
	}
	if digest, n, err := digestFile(filepath.Join(out, archive.Name)); err != nil || digest != archive.SHA256 || n != archive.Size {
		t.Fatal("archive digest mismatch")
	}
	write("overwritten")
	if err := restoreSnapshotAt(ctx, store, out, id, archive.Name, stopped); err != nil {
		t.Fatal(err)
	}
	t.Logf("restored %d-byte verified snapshot after overwriting guest data", archive.Size)
	cycle()
}
