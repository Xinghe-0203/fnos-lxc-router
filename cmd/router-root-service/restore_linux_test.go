package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fnos-router/internal/lxcroot"
)

func makeManagedFixture(t *testing.T, dir, id, ip string) lxcroot.InstanceSpec {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s := lxcroot.InstanceSpec{ID: id, Name: "managed", Bridge: "lan0", MAC: "02:11:22:33:44:55", AddressMode: "dhcp", MemoryMiB: 512, VCPUs: 1, ImageID: "istoreos-x86-64"}
	if ip != "" {
		s.AddressMode = "static"
		s.Address = ip
		s.Gateway = "192.168.213.1"
		s.DNS = []string{"1.1.1.1"}
	}
	if id != testArchiveID {
		s.MAC = "02:11:22:33:44:66"
	}
	network, err := validLXCNetwork(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeContainerFiles(dir, dir, s, network); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"bin/sh": "shell", "sbin/init": "init", "etc/fnos-router-boot": guestBoot,
		"etc/fnos-router-init": guestInit, "etc/init.d/rcS": guestRCS,
	} {
		if err := writeGuestScript(dir, "rootfs/"+name, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"etc/openwrt_release": "DISTRIB_ID='OpenWrt'\nDISTRIB_TARGET='x86/64'\nDISTRIB_ARCH='x86_64'\n",
		"etc/config/network":  mustNetwork(network), "etc/config/dhcp": mustDHCP(network),
	} {
		if err := writeGuestFile(dir, "rootfs/"+name, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func rawSnapshot(t *testing.T, store, out, name string) lxcroot.Archive {
	t.Helper()
	f, err := os.Create(filepath.Join(out, name))
	if err != nil {
		t.Fatal(err)
	}
	sum, size, err := compressArchive(context.Background(), toolPath("tar"), store, testArchiveID, f)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return lxcroot.Archive{Name: name, Size: size, SHA256: sum, Container: testArchiveID}
}

func testRestoreTarget(t *testing.T, store, out string) restoreTarget {
	t.Helper()
	return restoreTarget{store: store, snapshots: out, id: testArchiveID, stopped: func() bool { return true },
		bridges: func(context.Context) ([]string, error) { return []string{"lan0"}, nil },
		saveCurrent: func() (lxcroot.Archive, error) {
			return rawSnapshot(t, store, out, testArchiveID+"-1797510001.tar.gz"), nil
		},
	}
}

func TestBrokenSnapshotNeverDisplacesOriginal(t *testing.T) {
	store, out := t.TempDir(), t.TempDir()
	dir := filepath.Join(store, testArchiveID)
	spec := makeManagedFixture(t, dir, testArchiveID, "")
	rt := testRestoreTarget(t, store, out)
	rt.saveCurrent = func() (lxcroot.Archive, error) {
		t.Fatal("invalid snapshot reached commit")
		return lxcroot.Archive{}, nil
	}
	if err := checkManagedTree(dir, dir, spec); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"config", "ovs-up", "ovs-down", "rootfs/etc/fnos-router-boot", "rootfs/etc/fnos-router-init", "rootfs/etc/init.d/rcS", "rootfs/bin/sh", "rootfs/sbin/init", "rootfs/etc/config/network"} {
		t.Run(path, func(t *testing.T) {
			file := filepath.Join(dir, path)
			stashed := filepath.Join(store, "saved")
			if err := os.Rename(file, stashed); err != nil {
				t.Fatal(err)
			}
			if err := checkManagedTree(dir, dir, spec); err == nil {
				t.Fatal("broken archive source accepted")
			}
			snap := rawSnapshot(t, store, out, testArchiveID+"-1797510000.tar.gz")
			if err := os.Rename(stashed, file); err != nil {
				t.Fatal(err)
			}
			if _, err := rt.restore(context.Background(), snap.Name, snap.SHA256); err == nil {
				t.Fatal("broken snapshot published")
			}
			if err := checkManagedTree(dir, dir, spec); err != nil {
				t.Fatal("original changed", err)
			}
		})
	}
	if err := os.Chmod(filepath.Join(dir, "ovs-up"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkManagedTree(dir, dir, spec); err == nil {
		t.Fatal("nonexecutable OVS hook accepted")
	}
}

func TestRestoreRevalidatesBeforeCommit(t *testing.T) {
	store, out := t.TempDir(), t.TempDir()
	dir := filepath.Join(store, testArchiveID)
	const ip = "192.168.213.248/24"
	original := makeManagedFixture(t, dir, testArchiveID, ip)
	snap := rawSnapshot(t, store, out, testArchiveID+"-1797510000.tar.gz")
	ctx := context.Background()
	rt := testRestoreTarget(t, store, out)
	if err := checkManagedNetwork(ctx, store, original, rt.bridges); err != nil {
		t.Fatal("self conflict", err)
	}
	current := makeManagedFixture(t, dir, testArchiveID, "192.168.213.249/24")
	for _, sum := range []string{"", "foo", strings.Repeat("b", 64)} {
		if _, err := rt.restore(ctx, snap.Name, sum); err == nil {
			t.Fatal("accepted missing/wrong SHA-256")
		}
	}
	rt.saveCurrent = func() (lxcroot.Archive, error) { return lxcroot.Archive{}, errors.New("disk full") }
	if _, err := rt.restore(ctx, snap.Name, snap.SHA256); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatal("ignored backup failure", err)
	}
	rt.saveCurrent = func() (lxcroot.Archive, error) {
		id := "router-0123456789"
		makeManagedFixture(t, filepath.Join(store, id), id, ip)
		return snap, nil
	}
	if _, err := rt.restore(ctx, snap.Name, snap.SHA256); err == nil || !strings.Contains(err.Error(), "占用") {
		t.Fatal("late conflict", err)
	}
	if err := checkManagedNetwork(ctx, store, original, rt.bridges); err == nil {
		t.Fatal("static address already used")
	}
	if err := checkManagedNetwork(ctx, store, current, func(context.Context) ([]string, error) { return nil, nil }); err == nil {
		t.Fatal("missing bridge")
	}
	if err := checkManagedTree(dir, dir, current); err != nil {
		t.Fatal("original changed", err)
	}
}

func TestNoReplacePublication(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, ".archive-123"), filepath.Join(dir, "snapshot")
	if os.WriteFile(from, []byte("one"), 0600) != nil {
		t.Fatal("fixture")
	}
	if err := atomicRename(from, to, noReplace); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(from); !os.IsNotExist(err) {
		t.Fatal("left duplicate name")
	}
	if os.WriteFile(from, []byte("two"), 0600) != nil {
		t.Fatal("fixture")
	}
	if err := atomicRename(from, to, noReplace); !os.IsExist(err) {
		t.Fatal("overwrote snapshot", err)
	}
	if data, _ := os.ReadFile(to); string(data) != "one" {
		t.Fatal("changed original")
	}
}
func TestBackupAndBootAgreeOnFirstBootInputs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), testArchiveID)
	spec := makeManagedFixture(t, dir, testArchiveID, "")
	check := func(ok bool) {
		t.Helper()
		err := checkManagedTree(dir, dir, spec)
		if (err == nil) != ok {
			t.Fatalf("ready=%v, check=%v", ok, err)
		}
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "rootfs/etc", name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(firstBoot, []byte("partial"))
	check(false)
	write(firstBoot, []byte("pending\n"))
	check(false)
	write("fnos-router-network", []byte("new"))
	check(false) // a changed network must not mask a missing dhcp seed
	write("fnos-router-dhcp", []byte("dhcp"))
	check(true)
	write("fnos-boot.log", []byte("boot driver: FAILED first-boot-network\n"))
	check(false)
	if err := prepareGuestBoot(dir); err == nil {
		t.Fatal("failed first boot silently discarded")
	}
	if b, err := readGuestFile(dir, "rootfs/etc/"+firstBoot, 32); err != nil || string(b) != "pending\n" {
		t.Fatal("preflight modified the marker")
	}
	write("fnos-boot.log", nil)
	check(true)
	if err := os.Mkdir(filepath.Join(dir, "rootfs/etc/.fnos-router-network-stage"), 0700); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestRefuseCorruptedManagedHooks(t *testing.T) {
	for _, name := range []string{"ovs-up", "ovs-down", "rootfs/etc/fnos-router-boot", "rootfs/etc/fnos-router-init"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), testArchiveID)
			spec := makeManagedFixture(t, dir, testArchiveID, "")
			if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := checkManagedTree(dir, dir, spec); err == nil {
				t.Fatal("accepted corrupt executable")
			}
		})
	}
}

func TestArchivePostCommitStatusRetainsRecoveryPoint(t *testing.T) {
	a := lxcroot.Archive{Container: testArchiveID, Name: testArchiveID + "-1797510000.tar.gz", Size: 10, SHA256: strings.Repeat("b", 64)}
	for _, tc := range []struct {
		err       error
		uncertain bool
	}{
		{nil, false}, {errors.New("not committed"), false}, {publishedError("cleanup pending"), true},
	} {
		r := archiveResult(a, tc.err)
		if r.OK != (tc.err == nil) || r.Unconfirmed != tc.uncertain || r.Archive == nil || r.Archive.Name != a.Name {
			t.Fatalf("wrong publication status: %+v", r)
		}
	}
}

func TestStagingSyncSkipsGuestLinksAndHonorsCancellation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("/nonexistent/guest-binary", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := syncRestoredTree(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := syncRestoredTree(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestRestoreRejectsSameNameReplacementAndTrailingBytes(t *testing.T) {
	store, out := t.TempDir(), t.TempDir()
	dir := filepath.Join(store, testArchiveID)
	spec := makeManagedFixture(t, dir, testArchiveID, "")
	a := rawSnapshot(t, store, out, testArchiveID+"-1797510000.tar.gz")
	if err := os.WriteFile(filepath.Join(dir, "rootfs/content"), []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	b := rawSnapshot(t, store, out, a.Name)
	rt := testRestoreTarget(t, store, out)
	rt.saveCurrent = func() (lxcroot.Archive, error) { t.Fatal("replacement accepted"); return lxcroot.Archive{}, nil }
	if a.SHA256 == b.SHA256 {
		t.Fatal("fixture not replaced")
	}
	if _, err := rt.restore(context.Background(), a.Name, a.SHA256); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("digest mismatch ignored: %v", err)
	}
	path := filepath.Join(out, a.Name)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString("extra"); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	sum, _, err := digestFile(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.restore(context.Background(), a.Name, sum); err == nil || !strings.Contains(err.Error(), "多余") {
		t.Fatalf("trailing data ignored: %v", err)
	}
	if err := checkManagedTree(dir, dir, spec); err != nil {
		t.Fatal(err)
	}
}
