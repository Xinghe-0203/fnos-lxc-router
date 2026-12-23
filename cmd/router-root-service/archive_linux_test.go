package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveIndexTracksReplacementAndRemoval(t *testing.T) {
	dir := t.TempDir()
	index := make(archiveIndex)
	path := filepath.Join(dir, "router-abcdef0123-10000000000.tar.gz")
	read := func() string {
		t.Helper()
		items, err := index.list(dir)
		if err != nil || len(items) != 1 || items[0].Container != "router-abcdef0123" {
			t.Fatalf("list: %v %v", items, err)
		}
		return items[0].SHA256
	}
	write := func(data string) {
		t.Helper()
		tmp := path + ".part"
		if err := os.WriteFile(tmp, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	write("one")
	sum := read()
	if sum == "" || read() != sum {
		t.Fatal("unstable digest")
	}
	write("two")
	if read() == sum {
		t.Fatal("replacement reused stale digest")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if items, err := index.list(dir); err != nil || len(items) != 0 || len(index[dir]) != 0 {
		t.Fatal("deleted entry retained")
	}
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	if _, err := index.list(dir); err == nil {
		t.Fatal("unexpected link reported as successful scan")
	}
	if protectArchiveFile(path, 1) == nil {
		t.Fatal("link accepted")
	}
}

func TestInterruptedConfigureBlocksMaintenance(t *testing.T) {
	store := t.TempDir()
	dir := filepath.Join(store, testArchiveID)
	if err := os.MkdirAll(filepath.Join(dir, ".configure"), 0700); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	ctx := context.Background()
	stopped := func() bool { return true }
	if _, err := writeArchiveAt(ctx, store, testArchiveID, out, 1, stopped); err == nil || !strings.Contains(err.Error(), ".configure") {
		t.Fatalf("export %v", err)
	}
	if err := restoreSnapshotAt(ctx, store, out, testArchiveID, testArchiveID+"-1797510000.tar.gz", stopped); err == nil || !strings.Contains(err.Error(), ".configure") {
		t.Fatalf("restore %v", err)
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Fatal("published broken backup")
	}
}

func TestRestoreSnapshotRoundTrip(t *testing.T) {
	store, out := t.TempDir(), t.TempDir()
	dir := filepath.Join(store, testArchiveID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for path, data := range map[string]string{
		"meta.json":                  `{"id":"` + testArchiveID + `"}`,
		"rootfs/etc/openwrt_release": "DISTRIB_ID='OpenWrt'\nDISTRIB_TARGET='x86/64'\nDISTRIB_ARCH='x86_64'\n",
		"rootfs/bin/sh":              "fixture", "rootfs/sbin/init": "fixture",
		"rootfs/etc/config/network": originalNetwork + "config route\n option target '10.0.0.0/8'\n",
		"rootfs/etc/config/dhcp":    "custom",
	} {
		if err := writeGuestFile(dir, path, []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	const name = testArchiveID + "-1797510000.tar.gz"
	f, err := os.Create(filepath.Join(out, name))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := compressArchive(ctx, toolPath("tar"), store, testArchiveID, f); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := writeGuestFile(dir, "rootfs/etc/config/dhcp", []byte("changed")); err != nil {
		t.Fatal(err)
	}
	calls := 0
	if err := restoreSnapshotAt(ctx, store, out, testArchiveID, name, func() bool { calls++; return calls == 1 }); err == nil {
		t.Fatal("ignored restart during extract")
	}
	if b, _ := readGuestFile(dir, "rootfs/etc/config/dhcp", 100); string(b) != "changed" {
		t.Fatal("overwrote active tree")
	}
	if err := restoreSnapshotAt(ctx, store, out, testArchiveID, name, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if b, _ := readGuestFile(dir, "rootfs/etc/config/dhcp", 100); string(b) != "custom" {
		t.Fatal("failed to restore")
	}
	if b, _ := readGuestFile(dir, "rootfs/etc/config/network", 1024); !strings.Contains(string(b), "config route") {
		t.Fatal("lost guest route")
	}
}
