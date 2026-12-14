package lxcportable

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Cancel at the last reversible step: all staged bytes and metadata have
// already been verified, but the lease owner has not promoted the directory.
type cancelBeforePublish struct {
	*destination
	cancel   context.CancelFunc
	verified bool
}

func (d *cancelBeforePublish) WithPreparedMapping(ctx context.Context, digest string, uid, gid uint32, populate func(string) error) error {
	return d.destination.WithPreparedMapping(ctx, digest, uid, gid, func(root string) error {
		if err := populate(root); err != nil {
			return err
		}
		d.verified = true
		d.cancel()
		return nil
	})
}

func TestCancelBeforePublishPreservesEarlierRestoreAndSource(t *testing.T) {
	x := fixture(t)
	old, oldBytes := x.export(t)
	must(t, x.restore(t, old, oldBytes))
	previous := x
	previous.src.root = filepath.Join(x.dst.private, old.SHA256, "rootfs")
	must(t, os.WriteFile(filepath.Join(x.src.root, "etc/openclash/config/test.yaml"), []byte("updated fixture rule\n"), 0600))
	next, nextBytes := x.export(t)
	if next.SHA256 == old.SHA256 {
		t.Fatal("source did not change")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := &cancelBeforePublish{destination: x.dst, cancel: cancel}
	err := x.store.restore(ctx, bytes.NewReader(nextBytes), x.pub, next, d, x.mapping)
	if !errors.Is(err, context.Canceled) || !d.verified {
		t.Fatal("restore did not reach the pre-publish cancellation", err)
	}
	names, err := os.ReadDir(x.dst.private)
	must(t, err)
	if len(names) != 1 || names[0].Name() != old.SHA256 {
		t.Fatal("partial restore published or previous disk lost")
	}
	for _, check := range []struct {
		disk     sample
		manifest Manifest
		wire     []byte
	}{{previous, old, oldBytes}, {x, next, nextBytes}} {
		got, wire := check.disk.export(t)
		if got != check.manifest || !bytes.Equal(wire, check.wire) {
			t.Fatal("cancellation changed surviving data")
		}
	}
	noFiles(t, x.store.Dir)
}
