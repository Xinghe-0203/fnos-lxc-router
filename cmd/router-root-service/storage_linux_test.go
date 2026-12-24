package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcroot"
)

const testArchiveID = "router-abcdef0123"

func TestGeneratedCgroupLimits(t *testing.T) {
	dir := t.TempDir()
	spec := lxcroot.InstanceSpec{ID: testArchiveID, MemoryMiB: 512, VCPUs: 2}
	if limitsConfigured(dir, spec) {
		t.Fatal("missing config counted as limited")
	}
	if err := writeContainerFiles(dir, dir, spec, guest.Network{}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "config"))
	if err != nil || !strings.Contains(string(data), "lxc.cgroup2.memory.max = 536870912\nlxc.cgroup2.cpu.max = 200000 100000\n") || !limitsConfigured(dir, spec) {
		t.Fatalf("limits missing: %v", err)
	}
	spec.VCPUs = 1
	if limitsConfigured(dir, spec) {
		t.Fatal("mismatched quota reported as configured")
	}
}

func TestArchiveBudgetAndDigest(t *testing.T) {
	dir := t.TempDir()
	w := archiveWriter{dir: dir, written: lxcroot.MaxArchiveBytes - 1, out: io.Discard}
	if n, err := w.Write([]byte("ab")); n != 0 || err == nil {
		t.Fatal("accepted oversized archive")
	}
	if err := requireSpace(dir, 1<<60); err == nil {
		t.Fatal("accepted impossible allocation")
	}
	if err := requireSpace(filepath.Join(dir, "missing"), 0); err == nil {
		t.Fatal("accepted missing target")
	}
	name := testArchiveID + "-1797510000.tar.gz"
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("copy"), 0600); err != nil {
		t.Fatal(err)
	}
	if deleteArchive(context.Background(), dir, name, strings.Repeat("0", 64)) == nil {
		t.Fatal("accepted changed backup")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if deleteArchive(ctx, dir, name, "") == nil {
		t.Fatal("cancelled delete removed snapshot")
	}
	sum, _, err := digestFile(context.Background(), path)
	if err != nil || deleteArchive(context.Background(), dir, name, sum) != nil {
		t.Fatal("verified backup not removed")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file remains")
	}
}

func TestRestorePreservesExistingStash(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "container")
	stash := target + ".restore-old"
	for _, dir := range []string{target, stash} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := replaceStoppedContainer(context.Background(), target, t.TempDir()); err == nil {
		t.Fatal("stale stash overwritten")
	}
	for _, dir := range []string{target, stash} {
		if _, err := os.Stat(dir); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(stash); err != nil {
		t.Fatal(err)
	}
	if err := replaceStoppedContainer(context.Background(), target, filepath.Join(parent, "missing")); err == nil {
		t.Fatal("missing source accepted")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal("rollback failed")
	}
}

func TestLegacyDeviceEntriesAndArchiveSpace(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "archive.tar.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, entry := range []struct {
		name string
		kind byte
	}{
		{"meta.json", tar.TypeReg}, {"rootfs/etc/config/network", tar.TypeReg},
		{consoleDevice, tar.TypeChar}, {dockerDevice, tar.TypeBlock},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: testArchiveID + "/" + entry.name, Typeflag: entry.kind, Mode: 0600}); err != nil {
			t.Fatal(err)
		}
	}
	for _, closer := range []io.Closer{tw, gz, f} {
		if err := closer.Close(); err != nil {
			t.Fatal(err)
		}
	}
	f, err = os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if validateArchive(ctx, f, 4096) == nil {
		t.Fatal("accepted archive without enough room")
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	if err := validateArchive(ctx, f, 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	args := append(archiveExclusions(), "-xzf", "-", "-C", out)
	if msg, err := runFixedInput(ctx, f, "/usr/bin/tar", args...); err != nil {
		t.Fatalf("%s: %v", msg, err)
	}
	if _, err := os.Stat(filepath.Join(out, testArchiveID, "meta.json")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{consoleDevice, dockerDevice} {
		if _, err := os.Lstat(filepath.Join(out, testArchiveID, name)); !os.IsNotExist(err) {
			t.Fatal("device restored")
		}
	}
}

func TestCompressedArchiveRoundTrip(t *testing.T) {
	store := t.TempDir()
	dir := filepath.Join(store, testArchiveID)
	if err := os.MkdirAll(filepath.Join(dir, "rootfs", "etc"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), []byte(`{"id":"`+testArchiveID+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(t.TempDir(), "copy")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sum, n, err := compressArchive(ctx, "/usr/bin/tar", store, testArchiveID, file)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	got, size, err := digestFile(context.Background(), file.Name())
	if err != nil || sum != got || n != size {
		t.Fatal("compressed bytes differ")
	}
	if _, _, err := extractArchive(ctx, file.Name(), t.TempDir(), strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong digest accepted")
	}
	_, spec, err := extractArchive(ctx, file.Name(), t.TempDir(), sum)
	if err != nil || spec.ID != testArchiveID {
		t.Fatalf("round trip: %v", err)
	}
}
