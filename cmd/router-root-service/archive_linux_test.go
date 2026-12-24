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
	path := filepath.Join(dir, "router-abcdef0123-10000000000.tar.gz")
	read := func() string {
		t.Helper()
		page, err := listArchivePage(context.Background(), dir, "", 1)
		items := page.Items
		if err != nil || len(items) != 1 || items[0].Container != "router-abcdef0123" {
			t.Fatalf("list: %v %v", items, err)
		}
		return items[0].Version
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
		t.Fatal("unstable version")
	}
	write("two")
	if read() == sum {
		t.Fatal("replacement reused stale version")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if page, err := listArchivePage(context.Background(), dir, "", 1); err != nil || len(page.Items) != 0 || page.Total != 0 {
		t.Fatal("deleted entry retained")
	}
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	if _, err := listArchivePage(context.Background(), dir, "", 1); err == nil {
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
	rt := restoreTarget{store: store, snapshots: out, id: testArchiveID, stopped: stopped}
	if _, err := rt.restore(ctx, testArchiveID+"-1797510000.tar.gz", strings.Repeat("a", 64)); err == nil || !strings.Contains(err.Error(), ".configure") {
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
	makeManagedFixture(t, dir, testArchiveID, "")
	for path, data := range map[string]string{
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
	sum, _, err := compressArchive(ctx, toolPath("tar"), store, testArchiveID, f)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := writeGuestFile(dir, "rootfs/etc/config/dhcp", []byte("changed")); err != nil {
		t.Fatal(err)
	}
	calls := 0
	rt := testRestoreTarget(t, store, out)
	rt.stopped = func() bool { calls++; return calls == 1 }
	if _, err := rt.restore(ctx, name, sum); err == nil {
		t.Fatal("ignored restart during extract")
	}
	if b, _ := readGuestFile(dir, "rootfs/etc/config/dhcp", 100); string(b) != "changed" {
		t.Fatal("overwrote active tree")
	}
	rt.stopped = func() bool { return true }
	if _, err := rt.restore(ctx, name, sum); err != nil {
		t.Fatal(err)
	}
	if b, _ := readGuestFile(dir, "rootfs/etc/config/dhcp", 100); string(b) != "custom" {
		t.Fatal("failed to restore")
	}
	if b, _ := readGuestFile(dir, "rootfs/etc/config/network", 1024); !strings.Contains(string(b), "config route") {
		t.Fatal("lost guest route")
	}
}

// A legacy publisher could stop after link(2), before unlinking its temporary
// name. Only that exact pair is safe to recover at service startup.
func TestInterruptedArchivePublication(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned archive fixtures")
	}
	for _, tc := range []struct {
		name, tmp string
		mode      os.FileMode
		recover   bool
	}{
		{"legacy", ".archive-4088192642", 0640, true},
		{"unrelated", ".archive-unrelated", 0640, false},
		{"permissions", ".archive-4088192642", 0600, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tmp, final := filepath.Join(dir, tc.tmp), filepath.Join(dir, testArchiveID+"-1797510000.tar.gz")
			if err := os.WriteFile(tmp, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(tmp, tc.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(tmp, final); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				if err := recoverLinkedPublication(dir, entries, os.Getegid()); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Lstat(tmp); os.IsNotExist(err) != tc.recover {
					t.Fatalf("temporary entry: %v", err)
				}
				if err := protectArchiveFile(final, os.Getegid()); (err == nil) != tc.recover {
					t.Fatalf("published entry: %v", err)
				}
				if b, err := os.ReadFile(final); err != nil || string(b) != "original" {
					t.Fatal("lost archive contents")
				}
			}
		})
	}
}
