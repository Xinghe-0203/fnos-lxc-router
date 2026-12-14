package lxclocal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReviewAndReopenSealedReceiver(t *testing.T) {
	c, h, op := fixture(t)
	ctx := t.Context()
	uid, gid := op.Mapping.UIDBase, op.Mapping.GIDBase
	token, err := c.Receiver(ctx, uid, gid)
	must(t, err)
	if token == [32]byte{} {
		t.Fatal("empty destination binding")
	}
	if got, err := c.CheckPrepared(ctx, op.RootfsSHA256, uid, gid); err == nil || got != (Prepared{}) {
		t.Fatal("unprepared stage exposed")
	}
	calls := 0
	err = c.WithReviewedMapping(ctx, op.RootfsSHA256, uid, gid, token, func(root string) error {
		calls++
		if _, err := c.Receiver(ctx, uid, gid); !errors.Is(err, ErrBusy) {
			t.Fatal("lease released during verified extraction")
		}
		return guest(root)
	})
	must(t, err)
	other := *c
	a, err := other.CheckPrepared(ctx, op.RootfsSHA256, uid, gid)
	must(t, err)
	b, err := c.CheckPrepared(ctx, op.RootfsSHA256, uid, gid)
	must(t, err)
	if calls != 1 || len(h.calls) != 0 || a != b || a.Receiver != token || a.RootfsSHA256 != op.RootfsSHA256 ||
		a.Mapping != op.Mapping || a.Identity == [32]byte{} || a.Identity == token {
		t.Fatal("invalid prepared receipt")
	}
	created := run(t, c, op)
	if created.Identity == a.Identity {
		t.Fatal("prepared identity became an instance permit")
	}
	if _, err = other.CheckPrepared(ctx, op.RootfsSHA256, uid, gid); err == nil {
		t.Fatal("consumed source still reported prepared")
	}
}
func TestReceiverDriftRejectsUnreviewedDestination(t *testing.T) {
	for _, branch := range []string{"empty", "wrong", "other-store", "mapping", "parent", "records", "during", "canceled"} {
		t.Run(branch, func(t *testing.T) {
			c, h, op := fixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			uid, gid := op.Mapping.UIDBase, op.Mapping.GIDBase
			token, err := c.Receiver(ctx, uid, gid)
			must(t, err)
			replace := func(path string, mode os.FileMode) {
				must(t, os.Rename(path, path+".old"))
				must(t, os.Mkdir(path, 0700))
				must(t, os.Chmod(path, mode))
			}
			switch branch {
			case "empty":
				token = [32]byte{}
			case "wrong":
				token[0] ^= 1
			case "other-store":
				other, _, _ := fixture(t)
				token, err = other.Receiver(ctx, uid, gid)
				must(t, err)
			case "mapping":
				uid++
			case "parent":
				replace(c.guestDir(op.Mapping), 0710)
			case "records":
				replace(filepath.Join(c.root, "records"), 0700)
			case "canceled":
				cancel()
			}
			calls := 0
			err = c.WithReviewedMapping(ctx, op.RootfsSHA256, uid, gid, token, func(root string) error {
				calls++
				replace(filepath.Join(c.root, "instances"), 0700)
				return guest(root)
			})
			if err == nil || calls > 1 || (branch != "during" && calls != 0) || (branch == "during" && calls != 1) ||
				len(h.calls) != 0 || !absent(c.prep(op.RootfsSHA256)) {
				t.Fatal("unchecked destination wrote or published a stage")
			}
		})
	}
}
func TestPreparedReceiptDoesNotTrustAnEditedTree(t *testing.T) {
	for _, v := range []string{"bytes", "extra", "seal", "parent", "map", "ownership", "digest", "nested-mount"} {
		t.Run(v, func(t *testing.T) {
			c, h, op := prepared(t)
			dir := c.prep(op.RootfsSHA256)
			switch v {
			case "bytes":
				must(t, os.WriteFile(filepath.Join(dir, "rootfs/etc/openwrt_release"), []byte("changed"), 0600))
			case "extra":
				must(t, os.WriteFile(filepath.Join(dir, "foreign"), []byte("extra"), 0600))
			case "seal":
				must(t, os.Truncate(filepath.Join(dir, "seal.json"), 10))
			case "parent":
				must(t, os.Chmod(c.guestDir(op.Mapping), 0755))
			case "map":
				op.Mapping.GIDBase++
			case "ownership":
				h.badOwner = true
			case "digest":
				op.RootfsSHA256 = "../relative"
			case "nested-mount":
				h.fsMounted = true
			}
			got, err := c.CheckPrepared(t.Context(), op.RootfsSHA256, op.Mapping.UIDBase, op.Mapping.GIDBase)
			if err == nil || got != (Prepared{}) || len(h.calls) != 0 {
				t.Fatal("unverified stage exposed")
			}
		})
	}
}
