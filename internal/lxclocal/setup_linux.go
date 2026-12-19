package lxclocal

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"fnos-router/internal/lxcnic"
)

// CheckFreshSetup is a read-only pre-seed diagnostic for the operator.
// It neither acquires the native lease nor reserves an allocation. Never
// substitute this observation for the checks under the actual operation lock.
func (c *Client) CheckFreshSetup(ctx context.Context, m Mapping) error {
	if c == nil || c.host == nil || ctx == nil || !m.valid() || !filepath.IsAbs(c.root) {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	before, err := c.freshSetupLayout(m)
	if err != nil {
		return err
	}
	if err := c.setupReady(ctx, m); err != nil {
		return err
	}
	after, err := c.freshSetupLayout(m)
	if err != nil || before != after {
		return ErrChanged
	}
	return ctx.Err()
}

func (c *Client) setupReady(ctx context.Context, m Mapping) error {
	// The native start preflight also checks lxc-stop. These calls only
	// check mappings, file metadata, AppArmor and cgroup prerequisites.
	for _, action := range []string{"create", "start"} {
		if err := c.host.ready(ctx, action, m); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

type setupLayout struct {
	changed        [5]syscall.Timespec
	storage        storePin
	reviews, guest inode
}

func (c *Client) freshSetupLayout(m Mapping) (setupLayout, error) {
	var s setupLayout
	if c.host.trusted(c.root) != nil || c.host.unmounted(c.root) != nil {
		return s, ErrState
	}
	// This is solely for a clean first installation with no NIC state.
	// Existing catalogs, even valid ones, belong to the separate start
	// interlock; never inspect their contents, change or discard them.
	nic := filepath.Join(filepath.Dir(c.root), lxcnic.DirectoryName)
	if c.host.unmounted(nic) != nil || !absent(nic) {
		return s, ErrState
	}
	s, err := c.freshMetadata(false)
	if err != nil {
		return s, err
	}
	guest, err := c.guestParent(m, "")
	if err != nil {
		return s, ErrState
	}
	s.guest = guest
	return s, nil
}

// Also used to verify a private, unpublished metadata tree before
// installation. This alone does not establish host or guest identity.
func (c *Client) freshMetadata(staging bool) (setupLayout, error) {
	var s setupLayout
	pin, err := c.storageMetadata(staging)
	if err != nil {
		return s, ErrState
	}
	s.storage = pin
	path := filepath.Join(c.root, "reviews")
	if c.privateDir(path) != nil {
		return s, ErrState
	}
	reviews, err := os.Lstat(path)
	if err != nil || node(reviews).Dev != pin[0].Dev {
		return s, ErrState
	}
	s.reviews = node(reviews)
	// Exactly the four empty directories and the expected lease file. Inspect at most
	// one extra name, never read, enumerate or repair existing records.
	for i, entry := range []struct {
		leaf  string
		id    inode
		count int
	}{
		{".", pin[0], 5},
		{"prepared", pin[1], 0},
		{"records", pin[2], 0},
		{"instances", pin[3], 0},
		{"reviews", s.reviews, 0},
	} {
		f, err := os.OpenFile(filepath.Join(c.root, entry.leaf), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return s, ErrState
		}
		st, e := f.Stat()
		names, readErr := f.Readdirnames(entry.count + 1)
		if f.Close() != nil || e != nil || node(st) != entry.id || len(names) != entry.count ||
			(readErr != nil && readErr != io.EOF) {
			return s, ErrState
		}
		s.changed[i] = st.Sys().(*syscall.Stat_t).Ctim
	}
	return s, nil
}
