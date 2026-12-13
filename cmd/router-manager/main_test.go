package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestManagementKeyGeneratedAndRetained(t *testing.T) {
	p := filepath.Join(t.TempDir(), "management.key")
	key, err := managementKey(p)
	if err != nil || len(key) != 64 {
		t.Fatalf("first startup could not create a key: %v", err)
	}
	info, err := os.Stat(p)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("generated key is not private: %v", err)
	}
	if reused, err := managementKey(p); err != nil || reused != key {
		t.Fatalf("restart failed to reuse the original key: %v", err)
	}
}

func TestManagementKeyRefusesUnsafeLeafObjects(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "valid")
	if err := os.WriteFile(valid, []byte(strings.Repeat("a", 32)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		make func(string) error
	}{
		{"symlink", func(p string) error { return os.Symlink(valid, p) }},
		{"dangling", func(p string) error { return os.Symlink(filepath.Join(dir, "missing"), p) }},
		{"hardlink", func(p string) error { return os.Link(valid, p) }},
		{"fifo", func(p string) error { return syscall.Mkfifo(p, 0600) }},
		{"directory", func(p string) error { return os.Mkdir(p, 0700) }},
		{"world-readable", func(p string) error {
			// A restrictive umask can remove group/other bits during creation.
			// Set this synthetic fixture's exact mode without changing the test process umask.
			if err := os.WriteFile(p, []byte(strings.Repeat("a", 32)), 0600); err != nil {
				return err
			}
			return os.Chmod(p, 0644)
		}},
		{"oversize", func(p string) error { return os.WriteFile(p, []byte(strings.Repeat("a", 257)), 0600) }},
		{"delimiter", func(p string) error { return os.WriteFile(p, []byte(strings.Repeat("a", 32)+"\x00extra"), 0600) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(dir, c.name)
			if err := c.make(p); err != nil {
				if c.name == "fifo" && (err == syscall.EPERM || err == syscall.ENOTSUP) {
					t.Skip("sandbox does not permit a FIFO fixture")
				}
				t.Fatal(err)
			}
			if key, err := managementKey(p); key != "" || err == nil {
				t.Fatal("unexpectedly accepted an unsafe key file")
			}
		})
	}
}
