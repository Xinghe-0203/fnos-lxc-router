package lxclocal

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Hold size, content, owner, mode and mtime constant: the controller's
// independent tree seal must distinguish inode sharing from duplicate files.
func TestColdHardlinkSealAndExternalAliases(t *testing.T) {
	for _, change := range []string{"stable", "external", "split", "symlink-link"} {
		t.Run(change, func(t *testing.T) {
			c, h, op := fixture(t)
			ctx := t.Context()
			err := c.WithPreparedMapping(ctx, op.RootfsSHA256, shifted.UIDBase, shifted.GIDBase, func(root string) error {
				must(t, guest(root))
				if change == "symlink-link" {
					return os.Link(filepath.Join(root, "bin/sh"), filepath.Join(root, "bin/alias"))
				}
				return os.Link(filepath.Join(root, "bin/busybox"), filepath.Join(root, "sbin/alias"))
			})
			if change == "symlink-link" {
				if !errors.Is(err, ErrOwnership) || !absent(c.prep(op.RootfsSHA256)) {
					t.Fatal("linked symlink sealed", err)
				}
				return
			}
			must(t, err)
			check := func() error {
				_, err := c.CheckPrepared(ctx, op.RootfsSHA256, shifted.UIDBase, shifted.GIDBase)
				return err
			}
			must(t, check())
			root := filepath.Join(c.prep(op.RootfsSHA256), "rootfs")
			alias := filepath.Join(root, "sbin/alias")
			switch change {
			case "stable":
				run(t, c, op)
				called := false
				must(t, c.WithStoppedIdentity(ctx, op.ID, func(p string, _ [32]byte, _ uint64) error {
					called = true
					a, e := os.Lstat(filepath.Join(p, "sbin/alias"))
					must(t, e)
					b, e := os.Lstat(filepath.Join(p, "bin/busybox"))
					must(t, e)
					if !os.SameFile(a, b) {
						t.Fatal("promotion broke links")
					}
					return nil
				}))
				if !called {
					t.Fatal("missing stopped export window")
				}
				return
			case "external":
				must(t, os.Link(alias, filepath.Join(t.TempDir(), "outside")))
			case "split":
				dir := filepath.Dir(alias)
				parent, e := os.Lstat(dir)
				must(t, e)
				old, e := os.Lstat(alias)
				must(t, e)
				data, e := os.ReadFile(alias)
				must(t, e)
				must(t, os.Remove(alias))
				must(t, os.WriteFile(alias, data, old.Mode()))
				must(t, os.Chtimes(alias, old.ModTime(), old.ModTime()))
				must(t, os.Chtimes(dir, parent.ModTime(), parent.ModTime()))
			}
			if check() == nil || len(h.calls) != 0 {
				t.Fatal("changed topology accepted")
			}
		})
	}
}
