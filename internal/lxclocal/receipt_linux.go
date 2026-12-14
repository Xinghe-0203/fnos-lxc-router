package lxclocal

import (
	"context"
	"os"
	"path/filepath"
)

// Prepared is a read-only, local receipt for one unconsumed sealed guest.
// Identity identifies the prepared tree, NOT a future runtime instance.
// Receiver is a local storage binding, not proof of an operator or machine.
type Prepared struct {
	RootfsSHA256 string
	Mapping      Mapping
	Identity     [32]byte
	Receiver     [32]byte
}

// receiverLocation is called only within the same private .lock lease. Do not include
// timestamps or directory sizes: creating a temporary stage changes both.
func (c *Client) receiverLocation(ctx context.Context, m Mapping) ([32]byte, error) {
	var empty [32]byte
	if !m.valid() {
		return empty, ErrInvalid
	}
	if ctx.Err() != nil {
		return empty, ctx.Err()
	}
	if c.host.ready(ctx, "prepare", m) != nil {
		return empty, ErrOwnership
	}
	guest, err := c.guestParent(m, "")
	if err != nil {
		return empty, err
	}
	keys := [6]inode{guest}
	for i, leaf := range []string{".", "prepared", "records", "instances", ".lock"} {
		path := filepath.Join(c.root, leaf)
		st, err := os.Lstat(path)
		mode := os.ModeDir | 0700
		if leaf == ".lock" {
			mode = 0600
		}
		if err != nil || !private(st, c.owner, mode) || !noAttrs(path) || node(st).Dev != guest.Dev {
			return empty, ErrOwnership
		}
		keys[i+1] = node(st)
	}
	if ctx.Err() != nil {
		return empty, ctx.Err()
	}
	return hash(struct {
		Domain    string
		Mapping   Mapping
		Locations [6]inode
	}{"fnos-lxc-receiver/v1", m, keys}), nil
}

// Receiver identifies a dedicated local destination. For a single exact
// unconsumed allocation this stays readable so the operator can verify the
// original receipt. It never grants availability or reserves future space.
func (c *Client) Receiver(ctx context.Context, uidBase, gidBase uint32) ([32]byte, error) {
	var out [32]byte
	err := c.locked(ctx, func(ctx context.Context) error {
		var err error
		m := Mapping{uidBase, gidBase}
		if !m.valid() {
			return ErrInvalid
		}
		if err = c.available(ctx, m, allocation{locationOnly: true}); err != nil {
			return err
		}
		out, err = c.receiverLocation(ctx, m)
		return err
	})
	if err != nil {
		return [32]byte{}, err
	}
	return out, nil
}

// WithReviewedMapping adds the exact reviewed destination to the existing
// preflight. Both token comparisons occur under the same lease as extraction.
// A failed comparison never publishes the temporary tree.
func (c *Client) WithReviewedMapping(ctx context.Context, digest string, uidBase, gidBase uint32, expected [32]byte, populate func(string) error) error {
	if expected == [32]byte{} || populate == nil {
		return ErrInvalid
	}
	m := Mapping{uidBase, gidBase}
	return c.WithPreparedMapping(ctx, digest, uidBase, gidBase, func(root string) error {
		before, err := c.receiverLocation(ctx, m)
		if err != nil {
			return err
		}
		if before != expected {
			return ErrChanged
		}
		if err = populate(root); err != nil {
			return err
		}
		after, err := c.receiverLocation(ctx, m)
		if err != nil {
			return err
		}
		if after != expected {
			return ErrChanged
		}
		return nil
	})
}

// CheckPrepared independently reopens and hashes a committed, unused local
// stage under lock. It neither calls LXC nor allocates an instance or ticket.
func (c *Client) CheckPrepared(ctx context.Context, digest string, uidBase, gidBase uint32) (Prepared, error) {
	m := Mapping{uidBase, gidBase}
	if !validHex(digest, 64) || !m.valid() {
		return Prepared{}, ErrInvalid
	}
	var out Prepared
	err := c.locked(ctx, func(ctx context.Context) error {
		if err := c.available(ctx, m, allocation{approved: digest}); err != nil {
			return err
		}
		receiver, err := c.receiverLocation(ctx, m)
		if err != nil {
			return err
		}
		src := c.prep(digest)
		if c.privateDir(src) != nil {
			return ErrOwnership
		}
		entries, err := boundedNames(src, 2)
		if err != nil || len(entries) != 2 || entries[0] != "rootfs" || entries[1] != "seal.json" {
			return ErrOwnership
		}
		meta := filepath.Join(src, "seal.json")
		var s seal
		if c.readJSON(meta, &s) != nil || !s.valid() || s.Source != digest || s.Mapping != m {
			return ErrOwnership
		}
		parent, err := c.guestParent(m, "")
		if err != nil || parent != s.GuestParent {
			return ErrChanged
		}
		if _, err = c.tree(ctx, filepath.Join(src, "rootfs"), m, &s); err != nil {
			return err
		}
		var saved seal
		fresh, err := c.receiverLocation(ctx, m)
		if err != nil || receiver != fresh || c.available(ctx, m, allocation{approved: digest}) != nil || c.readJSON(meta, &saved) != nil || saved != s {
			return ErrChanged
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		id := hash(struct {
			Domain   string
			Receiver [32]byte
			Seal     seal
		}{"fnos-lxc-prepared/v1", receiver, s})
		out = Prepared{RootfsSHA256: digest, Mapping: m, Identity: id, Receiver: receiver}
		return nil
	})
	if err != nil {
		return Prepared{}, err
	}
	return out, nil
}
