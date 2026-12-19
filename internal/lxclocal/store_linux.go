package lxclocal

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

func node(f os.FileInfo) inode {
	st := f.Sys().(*syscall.Stat_t)
	return inode{uint64(st.Dev), uint64(st.Ino)}
}
func absent(path string) bool { _, err := os.Lstat(path); return os.IsNotExist(err) }
func private(f os.FileInfo, owner uint32, mode os.FileMode) bool {
	st := f.Sys().(*syscall.Stat_t)
	return f.Mode() == mode && st.Uid == owner && (f.IsDir() || st.Nlink == 1)
}
func (c *Client) privateDir(path string) error {
	f, err := os.Lstat(path)
	if err != nil || !private(f, c.owner, os.ModeDir|0700) || !noAttrs(path) {
		return ErrOwnership
	}
	return nil
}
func openRaw(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// Order matches the existing receiver digest. Exclude directory timestamps:
// creating an intent and replacing a record legitimately change them.
type storePin [5]inode

func (c *Client) storage() (storePin, error) {
	return c.storageMetadata(false)
}

// The staging name is only for validating a completely new store prior
// to atomic publication. All actual leases open the fixed .lock.
func (c *Client) storageMetadata(staging bool) (storePin, error) {
	lease := ".lock"
	if staging {
		lease = initLease
	}
	var keys storePin
	for i, leaf := range []string{".", "prepared", "records", "instances", lease} {
		path := filepath.Join(c.root, leaf)
		st, err := os.Lstat(path)
		mode := os.ModeDir | 0700
		if leaf == lease {
			mode = 0600
		}
		if err != nil || !private(st, c.owner, mode) || !noAttrs(path) ||
			(leaf == lease && st.Size() != 0) || (i > 0 && node(st).Dev != keys[0].Dev) {
			return storePin{}, ErrOwnership
		}
		keys[i] = node(st)
	}
	return keys, nil
}

func (c *Client) locked(ctx context.Context, fn func(context.Context) error) error {
	return c.lockedStore(ctx, func(ctx context.Context, _ storePin) error { return fn(ctx) })
}

func (c *Client) lockedStore(ctx context.Context, fn func(context.Context, storePin) error) error {
	if c == nil || ctx == nil || c.host == nil || !filepath.IsAbs(c.root) || c.host.trusted(c.root) != nil {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, maxDuration)
	defer cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if c.privateDir(c.root) != nil || c.host.unmounted(c.root) != nil {
		return ErrOwnership
	}
	path := filepath.Join(c.root, ".lock")
	lock, err := openRaw(path)
	if err != nil {
		return ErrUnavailable
	}
	defer lock.Close()
	f, err := lock.Stat()
	if err != nil || !private(f, c.owner, 0600) || f.Size() != 0 {
		return ErrOwnership
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return ErrBusy
	}
	pin, err := c.storage()
	if err != nil || pin[4] != node(f) {
		return ErrOwnership
	}
	return fn(ctx, pin)
}

func syncDirectory(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func writeJSON(path string, v any, replace bool) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeAtomic(path, b, replace)
}
func writeAtomic(path string, b []byte, replace bool) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".local-txn-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(b); err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if replace {
		if err = os.Rename(tmp.Name(), path); err != nil {
			return err
		}
	} else {
		if err = os.Link(tmp.Name(), path); err != nil {
			return err
		}
		if err = os.Remove(tmp.Name()); err != nil {
			return err
		}
	}
	return syncDirectory(dir)
}

func (c *Client) privateBytes(path string) ([]byte, inode, error) {
	f, err := openRaw(path)
	if err != nil {
		return nil, inode{}, ErrOwnership
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !private(st, c.owner, 0600) || st.Size() < 1 || st.Size() > 16384 {
		return nil, inode{}, ErrOwnership
	}
	b, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || int64(len(b)) != st.Size() {
		return nil, inode{}, ErrOwnership
	}
	return b, node(st), nil
}
func (c *Client) readJSON(path string, v any) error {
	b, _, err := c.privateBytes(path)
	if err != nil || json.Unmarshal(b, v) != nil {
		return ErrOwnership
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(b, canonical) {
		return ErrOwnership
	}
	return nil
}

func overlap(a, b uint32) bool { return uint64(a) < uint64(b)+65536 && uint64(b) < uint64(a)+65536 }

// WithPreparedMapping stages only an already authenticated local source. The
// trusted importer MUST verify digest over its exact source stream or a complete
// pinned provisioning recipe including all input digests and derived settings,
// complete ownership translation and close all files before returning. A second
// seal independently pins the expanded guest tree. Neither digest is a signature.
// Verify receiver IDs and their dedicated parent before accepting any files.
func (c *Client) WithPreparedMapping(ctx context.Context, digest string, uidBase, gidBase uint32, populate func(root string) error) error {
	expected := Mapping{uidBase, gidBase}
	if !expected.valid() || !validHex(digest, 64) || populate == nil {
		return ErrInvalid
	}
	return c.locked(ctx, func(ctx context.Context) error {
		target := c.prep(digest)
		if !absent(target) {
			return ErrOwnership
		}
		if c.host.ready(ctx, "prepare", expected) != nil || c.available(ctx, expected, allocation{}) != nil {
			return ErrOwnership
		}
		reserved, err := c.guestParent(expected, "")
		if err != nil {
			return err
		}
		parent := filepath.Dir(target)
		stage, err := os.MkdirTemp(parent, ".preparing-")
		if err != nil {
			return ErrUnavailable
		}
		// Hold a reference until cleanup so an unlinked stage inode cannot be
		// recycled by a replacement with the same temporary name.
		opened, err := os.OpenFile(stage, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
		if err != nil {
			return ErrOwnership
		}
		defer opened.Close()
		created, err := opened.Stat()
		if err != nil || c.privateDir(stage) != nil {
			return ErrOwnership
		}
		pin := scratchPin{filepath.Base(stage), node(created)}
		// Remove only the exact directory allocated here, never a replacement.
		// Interrupted staging is private and never adopted as a verified source.
		defer func() {
			if c.sameScratch(pin) && c.host.unmounted(stage) == nil {
				_ = os.RemoveAll(stage)
			}
		}()
		root := filepath.Join(stage, "rootfs")
		if !c.sameScratch(pin) || os.Mkdir(root, 0700) != nil || c.privateDir(root) != nil {
			return ErrUnavailable
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err = populate(root); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		info, err := os.Lstat(root)
		if err != nil || !info.IsDir() || !c.sameScratch(pin) {
			return ErrOwnership
		}
		children, err := boundedNames(stage, 1)
		if err != nil || len(children) != 1 || children[0] != "rootfs" {
			return ErrOwnership
		}
		m := c.host.guestOwner(info)
		if expected != m || c.host.ready(ctx, "prepare", m) != nil || c.available(ctx, m, allocation{scratch: pin}) != nil {
			return ErrOwnership
		}
		tree, err := c.scan(ctx, root, m, nil, true)
		if err != nil {
			return err
		}
		dest, err := c.guestParent(m, "")
		if err != nil {
			return err
		}
		if dest != reserved || c.available(ctx, m, allocation{scratch: pin}) != nil {
			return ErrChanged
		}
		s := seal{1, NewID(), digest, m, node(info), dest, tree}
		if err = writeJSON(filepath.Join(stage, "seal.json"), s, false); err != nil {
			return ErrUnavailable
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// The only writer is the local operator holding .lock. The parent is
		// inaccessible to the mapped guest and the application service.
		if !c.sameScratch(pin) || !absent(target) || os.Rename(stage, target) != nil || syncDirectory(parent) != nil {
			return ErrUnavailable
		}
		return nil
	})
}

func (c *Client) verify(ctx context.Context, r record) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	dir := c.dir(r.ID)
	if c.privateDir(dir) != nil {
		return ErrOwnership
	}
	info, err := os.Lstat(dir)
	if err != nil || node(info) != r.Directory {
		return ErrOwnership
	}
	data, key, err := c.privateBytes(filepath.Join(dir, "config"))
	if err != nil || key != r.Config || !bytes.Equal(data, c.config(r)) {
		return ErrOwnership
	}
	if parent, err := c.guestParent(r.Source.Mapping, r.ID); err != nil || parent != r.Source.GuestParent {
		return ErrOwnership
	}
	root := c.guestRoot(r)
	info, err = os.Lstat(root)
	if err != nil || !c.validRoot(info, r.Source.Mapping) || node(info) != r.Source.Root || c.host.unmounted(root) != nil {
		return ErrOwnership
	}
	return nil
}

// The LXC child opens the directory rootfs after switching to mapped IDs.
// Keep the metadata tree at 0700. A separate, already-provisioned sibling
// grants search (not listing or writing) solely to this guest's dedicated GID.
func (c *Client) guestDir(m Mapping) string {
	return c.root + "-guest-" + strconv.FormatUint(uint64(m.GIDBase), 10)
}
func (c *Client) guestRoot(r record) string { return filepath.Join(c.guestDir(r.Source.Mapping), r.ID) }
func (c *Client) guestParent(m Mapping, id string) (inode, error) {
	p := c.guestDir(m)
	parent, err := os.Lstat(p)
	if err != nil || !private(parent, c.owner, os.ModeDir|0710) || c.host.guestOwner(parent).GIDBase != m.GIDBase ||
		!noAttrs(p) || c.host.unmounted(p) != nil {
		return inode{}, ErrOwnership
	}
	top, err := os.Lstat(c.root)
	if err != nil || node(parent).Dev != node(top).Dev {
		return inode{}, ErrOwnership
	}
	d, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return inode{}, ErrOwnership
	}
	defer d.Close()
	names, err := d.Readdirnames(2)
	if (err != nil && err != io.EOF) || (id == "" && len(names) != 0) || (id != "" && (len(names) != 1 || names[0] != id)) {
		return inode{}, ErrOwnership
	}
	return node(parent), nil
}
