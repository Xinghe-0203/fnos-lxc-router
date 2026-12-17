package lxclocal

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestColdUserAttrSeal(t *testing.T) {
	for _, test := range []string{"stable", "change-value", "remove-empty", "add-root", "runtime", "private-dir", "unknown-name"} {
		t.Run(test, func(t *testing.T) {
			c, h, op := fixture(t)
			ctx := t.Context()
			add := func(p, k string, v []byte) {
				err := syscall.Setxattr(p, k, v, 0)
				if err == syscall.EOPNOTSUPP || err == syscall.EPERM {
					t.Skip("test filesystem lacks user xattrs")
				}
				must(t, err)
			}
			if test == "private-dir" {
				add(c.root, "user.tags", []byte("must fail"))
			}
			err := c.WithPreparedMapping(ctx, op.RootfsSHA256, shifted.UIDBase, shifted.GIDBase, func(root string) error {
				must(t, guest(root))
				must(t, os.Link(filepath.Join(root, "bin/busybox"), filepath.Join(root, "sbin/alias")))
				add(filepath.Join(root, "etc"), "user.tags", nil)
				add(filepath.Join(root, "bin/busybox"), "user.comment", []byte("old"))
				switch test {
				case "runtime":
					add(filepath.Join(root, "dev"), "user.comment", nil)
				case "unknown-name":
					add(filepath.Join(root, "etc"), "user.unknown", nil)
				}
				return nil
			})
			if test == "private-dir" || test == "runtime" || test == "unknown-name" {
				if err == nil || !absent(c.prep(op.RootfsSHA256)) {
					t.Fatal("forbidden metadata sealed")
				}
				return
			}
			must(t, err)
			check := func() error {
				_, e := c.CheckPrepared(ctx, op.RootfsSHA256, shifted.UIDBase, shifted.GIDBase)
				return e
			}
			must(t, check())
			root := filepath.Join(c.prep(op.RootfsSHA256), "rootfs")
			switch test {
			case "stable":
				run(t, c, op)
				called := false
				must(t, c.WithStoppedIdentity(ctx, op.ID, func(p string, _ [32]byte, _ uint64) error {
					called = true
					b := make([]byte, 3)
					n, err := syscall.Getxattr(filepath.Join(p, "sbin/alias"), "user.comment", b)
					must(t, err)
					if string(b[:n]) != "old" {
						t.Fatal("attribute lost after promotion")
					}
					return nil
				}))
				if !called {
					t.Fatal("missing stopped window")
				}
				// Only the attribute changes, not the file contents, mode, names
				// or mtime. A lease must not publish the previous inventory.
				if err := c.WithStoppedIdentity(ctx, op.ID, func(p string, _ [32]byte, _ uint64) error {
					add(filepath.Join(p, "sbin/alias"), "user.comment", []byte("new"))
					return nil
				}); err != ErrChanged {
					t.Fatal("metadata changed through stop window without detection", err)
				}
				return
			case "change-value":
				add(filepath.Join(root, "sbin/alias"), "user.comment", []byte("new"))
			case "remove-empty":
				must(t, syscall.Removexattr(filepath.Join(root, "etc"), "user.tags"))
			case "add-root":
				add(root, "user.description", []byte("extra"))
			}
			if check() == nil || len(h.calls) != 0 {
				t.Fatal("metadata-only change accepted")
			}
		})
	}
}
