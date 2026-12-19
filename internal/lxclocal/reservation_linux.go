package lxclocal

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// One slot per sealed source, including those already consumed by a bound
// instance. A live record and its retained seed + seal occupy ONE slot.
const maxSlots = 1024

// Only the current lease's own private scratch directory can be excluded.
// A crash leftover, even if its name looks plausible, blocks new allocations.
type scratchPin struct {
	name string
	key  inode
}

func (c *Client) sameScratch(p scratchPin) bool {
	if !strings.HasPrefix(p.name, ".preparing-") || filepath.Base(p.name) != p.name || p.key.Ino == 0 {
		return false
	}
	path := c.prep(p.name)
	info, err := os.Lstat(path)
	return err == nil && node(info) == p.key && c.privateDir(path) == nil
}

type allocation struct {
	// Empty means a fresh allocation, not a wildcard.
	approved string
	// Receiver is only a destination fingerprint. Readback of an existing
	// candidate still requires the caller's exact approved digest.
	locationOnly bool
	scratch      scratchPin
}

// Never enumerate an unbounded directory in memory. A partial read, an
// unexpected directory shape, or an overfull store is not proof of absence.
func boundedNames(path string, limit int) ([]string, error) {
	d, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, ErrOwnership
	}
	defer d.Close()
	var names []string
	for {
		batch, err := d.Readdirnames(min(64, limit+1-len(names)))
		names = append(names, batch...)
		if len(names) > limit {
			return nil, ErrOwnership
		}
		if err == io.EOF {
			break
		}
		if err != nil || len(batch) == 0 {
			return nil, ErrOwnership
		}
	}
	sort.Strings(names)
	return names, nil
}

func (c *Client) consumed(ctx context.Context) (map[string]record, error) {
	names, err := boundedNames(filepath.Join(c.root, "records"), maxSlots)
	if err != nil {
		return nil, err
	}
	// Both lists are sorted; valid record names have fixed-width IDs.
	// An instance missing both its record and seed is not a free slot.
	instances, err := boundedNames(filepath.Join(c.root, "instances"), maxSlots)
	if err != nil || len(instances) != len(names) {
		return nil, ErrOwnership
	}
	bound := make(map[string]record, len(names))
	for i, name := range names {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// A pending marker or interrupted metadata write is not a free slot.
		id, ok := strings.CutSuffix(name, ".json")
		if !ok || !validHex(id, 32) || instances[i] != id {
			return nil, ErrOwnership
		}
		var r record
		if c.readJSON(c.meta(id, ".json"), &r) != nil || r.ID != id || !r.Source.valid() ||
			r.Revision < 2 || (r.Revision%2 == 0) != (r.state() == "stopped") || r.Config.Ino == 0 || r.Directory.Ino == 0 {
			return nil, ErrOwnership
		}
		if _, duplicate := bound[r.Source.Source]; duplicate {
			return nil, ErrOwnership
		}
		bound[r.Source.Source] = r
	}
	return bound, nil
}

func separate(claims []Mapping) bool {
	for _, axis := range []func(Mapping) uint32{
		func(m Mapping) uint32 { return m.UIDBase },
		func(m Mapping) uint32 { return m.GIDBase },
	} {
		sort.Slice(claims, func(i, j int) bool { return axis(claims[i]) < axis(claims[j]) })
		for i := 1; i < len(claims); i++ {
			if overlap(axis(claims[i-1]), axis(claims[i])) {
				return false
			}
		}
	}
	return true
}

// available is used only under .lock. Do not amend or reclaim a prior
// reservation here. Validate the bounded metadata of every candidate, then
// hash the selected tree separately in the create/receipt paths.
func (c *Client) available(ctx context.Context, m Mapping, q allocation) error {
	if !m.valid() || (q.approved != "" && (!validHex(q.approved, 64) || q.locationOnly)) ||
		(q.scratch.name != "" && (q.approved != "" || q.locationOnly)) {
		return ErrOwnership
	}
	bound, err := c.consumed(ctx)
	if err != nil {
		return err
	}
	names, err := boundedNames(filepath.Join(c.root, "prepared"), maxSlots)
	if err != nil {
		return err
	}
	claims := make([]Mapping, 0, len(names)+1)
	matched, scratch := false, false
	for _, name := range names {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if name == q.scratch.name {
			if !c.sameScratch(q.scratch) {
				return ErrOwnership
			}
			scratch = true
			continue
		}
		if !validHex(name, 64) {
			return ErrOwnership
		}
		dir := c.prep(name)
		if c.privateDir(dir) != nil {
			return ErrOwnership
		}
		children, err := boundedNames(dir, 2)
		if err != nil || len(children) != 2 {
			return ErrOwnership
		}
		var s seal
		if c.readJSON(filepath.Join(dir, "seal.json"), &s) != nil || !s.valid() || s.Source != name {
			return ErrOwnership
		}
		if r, ok := bound[name]; ok {
			if children[0] != "seal.json" || children[1] != "seed" || r.Source != s {
				return ErrOwnership
			}
			seed, _, err := c.privateBytes(filepath.Join(dir, "seed"))
			if err != nil || string(seed) != seedConfig || c.verify(ctx, r) != nil {
				return ErrOwnership
			}
			delete(bound, name)
		} else {
			if children[0] != "rootfs" || children[1] != "seal.json" {
				return ErrOwnership
			}
			st, err := os.Lstat(filepath.Join(dir, "rootfs"))
			if err != nil || !c.validRoot(st, s.Mapping) || node(st) != s.Root {
				return ErrOwnership
			}
			parent, err := c.guestParent(s.Mapping, "")
			if err != nil || parent != s.GuestParent {
				return ErrOwnership
			}
			if name == q.approved || (q.locationOnly && s.Mapping == m) {
				if matched || s.Mapping != m {
					return ErrOwnership
				}
				matched = true
			}
		}
		claims = append(claims, s.Mapping)
	}
	if len(bound) != 0 || scratch != (q.scratch.name != "") || (q.approved != "" && !matched) {
		return ErrOwnership
	}
	if !matched {
		claims = append(claims, m)
	}
	if len(claims) > maxSlots || !separate(claims) {
		return ErrOwnership
	}
	return ctx.Err()
}
