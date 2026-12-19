package lxclocal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"fnos-router/internal/lxcnic"
)

// OpkgGuest is a local, expiring-by-comparison observation. It cannot be
// reconstructed from public metadata. It conveys no authorization to install.
type OpkgGuest struct {
	Evidence
	root    inode
	binding [32]byte
}

// MatchesRoot checks a pinned /proc/PID/root directory against the private
// stored root. A changed PID or a look-alike directory never authorizes it.
func (g OpkgGuest) MatchesRoot(root *os.File) bool {
	if g.binding == [32]byte{} || root == nil {
		return false
	}
	info, err := root.Stat()
	return err == nil && info.IsDir() && node(info) == g.root
}

func (OpkgGuest) String() string               { return "lxclocal.OpkgGuest{redacted}" }
func (g OpkgGuest) GoString() string           { return g.String() }
func (OpkgGuest) MarshalJSON() ([]byte, error) { return nil, ErrInvalid }

// ObserveOpkgGuest requires a running, disk-only, native LXC with matching
// config, process, root, mapping, boot and record. Include both lock domains
// in the observation; don't acquire a lock while waiting for human consent.
func (c *Client) ObserveOpkgGuest(ctx context.Context, id string) (OpkgGuest, error) {
	var g OpkgGuest
	err := c.withOpkg(ctx, id, func(_ context.Context, now OpkgGuest, _ func() error) error {
		g = now
		return nil
	})
	if err != nil {
		return OpkgGuest{}, err
	}
	return g, nil
}

// WithOpkgGuest retains the NIC-before-native lock order during an approved
// transaction. check must be called in the callback immediately before each
// dispatch. No host path, command, shell, writable descriptor or capabilities
// are provided. The callback and check must not be retained.
func (c *Client) WithOpkgGuest(ctx context.Context, expected OpkgGuest, fn func(context.Context, func() error) error) error {
	if fn == nil || expected.binding == [32]byte{} {
		return ErrInvalid
	}
	return c.withOpkg(ctx, expected.ID, func(ctx context.Context, g OpkgGuest, check func() error) error {
		if g != expected {
			return ErrChanged
		}
		return fn(ctx, check)
	})
}

func (c *Client) withOpkg(ctx context.Context, id string, fn func(context.Context, OpkgGuest, func() error) error) error {
	if c == nil || c.host == nil || ctx == nil || ctx.Err() != nil || !validHex(id, 32) || !filepath.IsAbs(c.root) || c.host.trusted(c.root) != nil {
		return ErrUnavailable
	}
	op := Request{Action: "status", ID: id}
	enter := func(nic catalogPin, nicOK func() bool) error {
		return c.withCheckedAction(ctx, op, func(ctx context.Context, s checked, clear func() bool) error {
			if s.pid <= 1 || s.rec.Running == [32]byte{} || !nicOK() {
				return ErrState
			}
			if !clear() {
				return ErrPending
			}
			g := OpkgGuest{Evidence: Evidence{Status: s.status(), PID: s.pid, RootfsSHA256: s.rec.Source.Source, Mapping: s.rec.Source.Mapping, NoNIC: true, InitGeneration: s.rec.Running},
				root: s.rec.Source.Root, binding: hash(struct {
					Native [32]byte
					NIC    catalogPin
				}{s.snap.binding, nic})}
			// c.check includes two fresh lxc-info observations plus process
			// generation, config, mapping and absence of other native intent.
			check := func() error {
				if ctx.Err() != nil || !clear() || !nicOK() {
					return ErrChanged
				}
				fresh, err := c.check(ctx, op)
				if err != nil || fresh.rec != s.rec || fresh.pid != s.pid || fresh.recordNode != s.recordNode ||
					!clear() || !nicOK() || ctx.Err() != nil {
					return ErrChanged
				}
				return nil
			}
			if err := fn(ctx, g, check); err != nil {
				return err
			}
			return check()
		})
	}
	dir := filepath.Join(filepath.Dir(c.root), lxcnic.DirectoryName)
	if c.host.unmounted(dir) != nil {
		return ErrOwnership
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, syscall.ENOENT) {
		return enter(catalogPin{}, func() bool { return absent(dir) && c.host.unmounted(dir) == nil })
	}
	if err != nil || !private(info, c.owner, os.ModeDir|0700) || !noAttrs(dir) {
		return ErrOwnership
	}
	st := info.Sys().(*syscall.Stat_t)
	return lxcnic.WithDiskOnlyStart(dir, func(stable func() bool) error {
		return enter(catalogPin{node(info), st.Ctim, st.Mtim}, func() bool {
			now, err := os.Lstat(dir)
			return err == nil && unchanged(info, now) && c.host.unmounted(dir) == nil && stable()
		})
	})
}
