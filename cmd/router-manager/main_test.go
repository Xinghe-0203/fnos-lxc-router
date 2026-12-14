package main

import (
	"errors"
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

// Model two initializers that both observed a missing credential.
func TestGeneratedKeyCompetingPublishers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "management.key")
	type result struct {
		key string
		err error
	}
	start := make(chan struct{})
	done := make(chan result, 2)
	for _, k := range []string{strings.Repeat("a", 64), strings.Repeat("b", 64)} {
		go func() {
			<-start
			done <- result{k, publishGeneratedKey(path, k)}
		}()
	}
	close(start)
	winner, loser := <-done, <-done
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || !errors.Is(loser.err, os.ErrExist) {
		t.Fatalf("expected one successful publication and one conflict: %v, %v", winner.err, loser.err)
	}
	if got, err := readManagementKey(path); err != nil || got != winner.key {
		t.Fatalf("published key was not retained as a private single-link file: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatal("unexpected key staging residue")
	}
}

func TestGeneratedKeyPreservesLateSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "management.key")
	target := filepath.Join(dir, "missing")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := publishGeneratedKey(path, strings.Repeat("a", 64)); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected a conflict with a late symlink, got %v", err)
	}
	if got, err := os.Readlink(path); err != nil || got != target {
		t.Fatal("late link was replaced or removed")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatal("unexpected target or staging residue")
	}
}
