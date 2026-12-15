package lxclocal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"fnos-router/internal/lxcnic"
)

type catalogPin struct {
	Directory         inode
	Changed, Modified syscall.Timespec
}

// Only start has a NIC interlock. A NIC hold must not itself prevent status
// or normal shutdown. Take the NIC lock BEFORE the native lock, including
// when comparing the original operator snapshot immediately before dispatch.
func (c *Client) withCheckedAction(ctx context.Context, op Request, fn func(context.Context, checked, func() bool) error) error {
	enter := func(pin catalogPin, nicClear func() bool) error {
		return c.lockedStore(ctx, func(ctx context.Context, store storePin) error {
			// A flock protects the opened inode, not a new file at its old
			// name. Retain the original storage generation across all reads.
			clear := func() bool {
				if !nicClear() || c.host.trusted(c.root) != nil || c.host.unmounted(c.root) != nil {
					return false
				}
				current, err := c.storage()
				return err == nil && current == store
			}
			if !clear() {
				return ErrPending
			}
			s, err := c.check(ctx, op)
			if err != nil {
				return err
			}
			if !clear() {
				return ErrPending
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// A new native store or NIC catalog requires a fresh review.
			s.snap.binding = hash(struct {
				Native  [32]byte
				Store   storePin
				Catalog catalogPin
			}{s.snap.binding, store, pin})
			return fn(ctx, s, clear)
		})
	}
	if op.Action != "start" {
		return enter(catalogPin{}, func() bool { return true })
	}
	if c == nil || ctx == nil || c.host == nil || !filepath.IsAbs(c.root) || c.host.trusted(c.root) != nil {
		return ErrUnavailable
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !op.valid() {
		return ErrInvalid
	}
	dir := filepath.Join(filepath.Dir(c.root), lxcnic.DirectoryName)
	if c.host.unmounted(dir) != nil {
		return ErrOwnership
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, syscall.ENOENT) {
		// A disk-only installation needs no NIC store. Never create one.
		// There is no directory to lock, so recheck actual absence under
		// the native lock. Any future NIC writer must hold both locks.
		return enter(catalogPin{}, func() bool {
			return c.host.trusted(c.root) == nil && c.host.unmounted(dir) == nil && absent(dir)
		})
	}
	if err != nil || !private(info, c.owner, os.ModeDir|0700) || !noAttrs(dir) {
		return ErrOwnership
	}
	err = lxcnic.WithDiskOnlyStart(dir, func(stable func() bool) error {
		stat := info.Sys().(*syscall.Stat_t)
		return enter(catalogPin{node(info), stat.Ctim, stat.Mtim}, func() bool {
			if c.host.trusted(c.root) != nil || c.host.unmounted(dir) != nil || !stable() {
				return false
			}
			now, err := os.Lstat(dir)
			return err == nil && unchanged(info, now)
		})
	})
	switch err {
	case lxcnic.ErrBusy:
		return ErrBusy
	case lxcnic.ErrPending:
		return ErrPending
	case lxcnic.ErrPrivate, lxcnic.ErrInvalid:
		return ErrOwnership
	}
	return err
}
