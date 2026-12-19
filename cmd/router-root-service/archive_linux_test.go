package main

import (
	"os"
	"path/filepath"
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
