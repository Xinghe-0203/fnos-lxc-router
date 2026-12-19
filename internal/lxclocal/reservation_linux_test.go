package lxclocal

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReservationRejectSecondRecipeBeforeExtraction(t *testing.T) {
	c, h, op := prepared(t)
	ctx := t.Context()
	called := false
	err := c.WithPreparedMapping(ctx, digest("other pinned recipe"), op.Mapping.UIDBase, op.Mapping.GIDBase, func(root string) error {
		called = true
		return guest(root)
	})
	if !errors.Is(err, ErrOwnership) || called || len(h.calls) != 0 {
		t.Fatalf("second recipe accepted; callback=%v err=%v", called, err)
	}
}

// Logical owners are attached to temporary inodes. Never chown or touch real
// account assignments, host directories, or an LXC daemon in this regression.
type allocationHost struct {
	*fakeHost
	owners map[inode]Mapping
}

func (h *allocationHost) guestOwner(st os.FileInfo) Mapping {
	if m, ok := h.owners[node(st)]; ok {
		return m
	}
	return h.fakeHost.guestOwner(st)
}
func (h *allocationHost) ready(ctx context.Context, action string, m Mapping) error {
	if !m.valid() {
		return ErrOwnership
	}
	return ctx.Err()
}
func logicalHost(c *Client, h *fakeHost) *allocationHost {
	a := &allocationHost{h, make(map[inode]Mapping)}
	c.host = a
	return a
}
func (a *allocationHost) dedicate(t *testing.T, m Mapping) {
	t.Helper()
	path := a.client.guestDir(m)
	if !absent(path) {
		return
	}
	must(t, os.Mkdir(path, 0700))
	must(t, os.Chmod(path, 0710))
	st, err := os.Lstat(path)
	must(t, err)
	a.owners[node(st)] = m
}
func (a *allocationHost) populate(root string, m Mapping) error {
	if err := guest(root); err != nil {
		return err
	}
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		st, e := d.Info()
		if e != nil {
			return e
		}
		a.owners[node(st)] = m
		return nil
	})
}
func (a *allocationHost) oldSeal(t *testing.T, op Request) {
	t.Helper()
	c := a.client
	a.dedicate(t, op.Mapping)
	path := c.prep(op.RootfsSHA256)
	must(t, os.Mkdir(path, 0700))
	root := filepath.Join(path, "rootfs")
	must(t, os.Mkdir(root, 0700))
	must(t, a.populate(root, op.Mapping))
	st, err := os.Lstat(root)
	must(t, err)
	dest, err := c.guestParent(op.Mapping, "")
	must(t, err)
	tree, err := c.tree(t.Context(), root, op.Mapping, nil)
	must(t, err)
	source := seal{1, NewID(), op.RootfsSHA256, op.Mapping, node(st), dest, tree}
	must(t, writeJSON(filepath.Join(path, "seal.json"), source, false))
}

func TestReservationExactReadbackAndConsumedOwnership(t *testing.T) {
	c, h, op := fixture(t)
	ctx := t.Context()
	m := op.Mapping
	token, err := c.Receiver(ctx, m.UIDBase, m.GIDBase)
	must(t, err)
	must(t, c.WithReviewedMapping(ctx, op.RootfsSHA256, m.UIDBase, m.GIDBase, token, guest))
	fresh := *c
	same, err := fresh.Receiver(ctx, m.UIDBase, m.GIDBase)
	must(t, err)
	if same != token {
		t.Fatal("destination fingerprint changed with a private stage")
	}
	proof, err := fresh.CheckPrepared(ctx, op.RootfsSHA256, m.UIDBase, m.GIDBase)
	must(t, err)
	if proof.Receiver != token || proof.Mapping != m {
		t.Fatal("wrong prepared receipt")
	}
	before := diskInventory(t, c)
	for _, d := range []string{op.RootfsSHA256, digest("same IDs new source")} {
		err = fresh.WithReviewedMapping(ctx, d, m.UIDBase, m.GIDBase, token, func(string) error { t.Fatal("receiver treated as free-space grant"); return nil })
		if !errors.Is(err, ErrOwnership) {
			t.Fatal("review bypassed prior reservation", err)
		}
	}
	if _, err = fresh.CheckPrepared(ctx, digest("other"), m.UIDBase, m.GIDBase); err == nil {
		t.Fatal("accepted different digest")
	}
	if diskInventory(t, c) != before || len(h.calls) != 0 {
		t.Fatal("readback mutated protected state")
	}
	run(t, c, op)
	if _, err = fresh.Receiver(ctx, m.UIDBase, m.GIDBase); err == nil {
		t.Fatal("consumed source still offered to Receiver")
	}
	if _, err = fresh.CheckPrepared(ctx, op.RootfsSHA256, m.UIDBase, m.GIDBase); err == nil {
		t.Fatal("consumed seal became a new candidate")
	}
}

func TestReservationIndependentSubIDRanges(t *testing.T) {
	cases := []struct {
		name    string
		m       Mapping
		allowed bool
	}{
		{"uid-same", Mapping{131072, 393216}, false},
		{"gid-same", Mapping{262144, 262144}, false},
		{"uid-last", Mapping{196607, 393216}, false},
		{"gid-last", Mapping{262144, 327679}, false},
		{"uid-first", Mapping{65537, 393216}, false},
		{"gid-first", Mapping{262144, 196609}, false},
		{"adjacent", Mapping{196608, 327680}, true},
		{"adjacent-lower", Mapping{65536, 196608}, true},
		{"different-axes-cross", Mapping{262144, 131072}, true},
		{"largest", Mapping{math.MaxUint32 - 65536, math.MaxUint32 - 65536}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, h, first := prepared(t)
			ctx := t.Context()
			a := logicalHost(c, h)
			m := tc.m
			a.dedicate(t, m)
			next := Request{Action: "create", ID: NewID(), Mapping: m, RootfsSHA256: digest("other recipe")}
			token, probe := c.Receiver(ctx, m.UIDBase, m.GIDBase)
			called := false
			populate := func(root string) error { called = true; return a.populate(root, m) }
			if !tc.allowed {
				if probe == nil {
					t.Fatal("nonexact overlapping binding accepted")
				}
				if err := c.WithPreparedMapping(ctx, next.RootfsSHA256, m.UIDBase, m.GIDBase, populate); err == nil || called {
					t.Fatal("overlap reached extraction")
				}
				return
			}
			must(t, probe)
			must(t, c.WithReviewedMapping(ctx, next.RootfsSHA256, m.UIDBase, m.GIDBase, token, populate))
			if !called {
				t.Fatal("exclusive reservation was not published")
			}
			run(t, c, first)
			// A consumed seed+seal pair must correspond to exactly one owned record,
			// rather than count twice or block an unrelated valid second allocation.
			_, err := c.CheckPrepared(ctx, next.RootfsSHA256, m.UIDBase, m.GIDBase)
			must(t, err)
			run(t, c, next)
			if len(h.writes()) != 2 {
				t.Fatal("unexpected lifecycle writes")
			}
		})
	}
}

func TestReservationLegacyConflictsBlockBothCreateAndReadback(t *testing.T) {
	for _, m := range []Mapping{shifted, {196607, 393216}, {262144, 327679}} {
		t.Run(fmt.Sprintf("%d-%d", m.UIDBase, m.GIDBase), func(t *testing.T) {
			c, h, a := prepared(t)
			ctx := t.Context()
			approved, err := c.Snapshot(ctx, a)
			must(t, err)
			b := Request{Action: "create", ID: NewID(), RootfsSHA256: digest("legacy overlapping stage"), Mapping: m}
			sim := logicalHost(c, h)
			sim.oldSeal(t, b)
			before := diskInventory(t, c)
			fresh := *c
			for _, op := range []Request{a, b} {
				if _, err = fresh.Snapshot(ctx, op); err == nil {
					t.Fatal("legacy overlap admitted")
				}
				if _, err = fresh.CheckPrepared(ctx, op.RootfsSHA256, op.Mapping.UIDBase, op.Mapping.GIDBase); err == nil {
					t.Fatal("ambiguous receipt accepted")
				}
				if _, err = fresh.Receiver(ctx, op.Mapping.UIDBase, op.Mapping.GIDBase); err == nil {
					t.Fatal("ambiguous destination accepted")
				}
			}
			if _, err = fresh.CompareAndRun(ctx, a, approved); err == nil || len(h.calls) != 0 || diskInventory(t, c) != before {
				t.Fatal("altered conflicted inventory or issued a stale create")
			}
		})
	}
}

func TestReservationDamagedInventoryFailsBeforeCallback(t *testing.T) {
	for _, name := range []string{"orphan-instance", "record-and-seed-lost", "old-scratch", "stray-name", "missing-seal", "bad-seal", "foreign-seal", "missing-root", "replaced-root", "seal-alias", "no-active-seed", "extra-file", "pending-record", "orphan-record", "orphan-seed", "corrupt-record", "duplicate-record", "seed-corrupt", "seed-gone", "changed-owner", "wrong-counters"} {
		t.Run(name, func(t *testing.T) {
			c, h, a := prepared(t)
			ctx := t.Context()
			sim := logicalHost(c, h)
			m := Mapping{327680, 524288}
			sim.dedicate(t, m)
			dir := c.prep(a.RootfsSHA256)
			meta := filepath.Join(dir, "seal.json")
			disk := filepath.Join(dir, "rootfs")
			rec := c.meta(a.ID, ".json")
			switch name {
			case "orphan-instance":
				must(t, os.Mkdir(c.dir(NewID()), 0700))
			case "old-scratch":
				must(t, os.Mkdir(c.prep(".preparing-previous"), 0700))
			case "stray-name":
				must(t, os.Mkdir(c.prep(strings.Repeat("Z", 64)), 0700))
			case "missing-seal":
				must(t, os.Remove(meta))
			case "bad-seal":
				must(t, os.Truncate(meta, 9))
			case "foreign-seal":
				var s seal
				must(t, c.readJSON(meta, &s))
				s.Source = digest("foreign seal")
				must(t, writeJSON(meta, s, true))
			case "missing-root":
				must(t, os.Rename(disk, filepath.Join(c.root, "preserved")))
			case "replaced-root":
				must(t, os.Rename(disk, filepath.Join(c.root, "preserved")))
				must(t, os.Mkdir(disk, 0700))
			case "seal-alias":
				must(t, os.Link(meta, filepath.Join(c.root, "alias")))
			case "no-active-seed":
				must(t, os.Rename(disk, filepath.Join(c.root, "preserved")))
				must(t, os.WriteFile(filepath.Join(dir, "seed"), []byte(seedConfig), 0600))
			case "extra-file":
				must(t, os.WriteFile(filepath.Join(dir, "unknown"), nil, 0600))
			case "pending-record":
				must(t, os.WriteFile(c.meta(a.ID, ".pending"), nil, 0600))
			default:
				run(t, c, a)
				var r record
				must(t, c.readJSON(rec, &r))
				switch name {
				case "record-and-seed-lost":
					must(t, os.Rename(dir, filepath.Join(c.root, "saved-seed")))
					must(t, os.Rename(rec, filepath.Join(c.root, "saved-record")))
				case "orphan-record":
					must(t, os.Rename(dir, filepath.Join(c.root, "preserved")))
				case "orphan-seed":
					must(t, os.Remove(rec))
				case "corrupt-record":
					must(t, os.Truncate(rec, 13))
				case "duplicate-record":
					r.ID = NewID()
					must(t, writeJSON(c.meta(r.ID, ".json"), r, false))
				case "seed-corrupt":
					must(t, os.Truncate(filepath.Join(dir, "seed"), 5))
				case "seed-gone":
					must(t, os.Remove(filepath.Join(dir, "seed")))
				case "changed-owner":
					r.Source.Nonce = NewID()
					must(t, writeJSON(rec, r, true))
				case "wrong-counters":
					r.Revision = 3
					must(t, writeJSON(rec, r, true))
				}
			}
			before := diskInventory(t, c)
			cmds := len(h.calls)
			err := c.WithPreparedMapping(ctx, digest("fresh"), m.UIDBase, m.GIDBase, func(string) error { t.Fatal("unresolved inventory reached caller"); return nil })
			if err == nil || diskInventory(t, c) != before || len(h.calls) != cmds {
				t.Fatal("corruption accepted, adopted or cleaned")
			}
		})
	}
}

func TestReservationRaceReopenAndCancel(t *testing.T) {
	c, h, first := fixture(t)
	ctx := t.Context()
	other := *c
	m := first.Mapping
	second := digest("competing import")
	started := make(chan struct{})
	resume := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- c.WithPreparedMapping(ctx, first.RootfsSHA256, m.UIDBase, m.GIDBase, func(root string) error {
			close(started)
			select {
			case <-resume:
				return guest(root)
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatal("first writer did not hold lease", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	called := false
	competing := func(string) error { called = true; return nil }
	err := other.WithPreparedMapping(ctx, second, m.UIDBase, m.GIDBase, competing)
	close(resume)
	must(t, <-done)
	if !errors.Is(err, ErrBusy) || called {
		t.Fatal("concurrent import reached extraction")
	}
	// A new client must derive the same decision solely from durable storage.
	reopened := &Client{root: c.root, owner: c.owner, host: h}
	if err = reopened.WithPreparedMapping(ctx, second, m.UIDBase, m.GIDBase, competing); !errors.Is(err, ErrOwnership) || called {
		t.Fatal("reopen forgot sealed allocation")
	}
	checked, err := reopened.Snapshot(ctx, first)
	must(t, err)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = reopened.CompareAndRun(canceled, first, checked); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel lost")
	}
	if _, err = reopened.CheckPrepared(ctx, first.RootfsSHA256, m.UIDBase, m.GIDBase); err != nil || len(h.calls) != 0 {
		t.Fatal("cancel consumed the original candidate")
	}
}

func TestReservationOwnScratchAndLeftovers(t *testing.T) {
	for _, kind := range []string{"cancel", "failed-import", "prior-orphan", "changed-scratch", "conflicting-stage"} {
		t.Run(kind, func(t *testing.T) {
			c, h, op := fixture(t)
			sim := logicalHost(c, h)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			token, err := c.Receiver(ctx, shifted.UIDBase, shifted.GIDBase)
			must(t, err)
			orphan := c.prep(".preparing-unrelated")
			marker := filepath.Join(orphan, "retain")
			other := Request{Action: "create", ID: NewID(), Mapping: shifted, RootfsSHA256: digest("old restored stage")}
			err = c.WithReviewedMapping(ctx, op.RootfsSHA256, shifted.UIDBase, shifted.GIDBase, token, func(root string) error {
				must(t, guest(root))
				switch kind {
				case "cancel":
					cancel()
				case "failed-import":
					return errors.New("bad signature")
				case "prior-orphan":
					must(t, os.Mkdir(orphan, 0700))
					must(t, os.WriteFile(marker, []byte("keep"), 0600))
				case "changed-scratch":
					dir := filepath.Dir(root)
					must(t, os.Rename(dir, orphan))
					must(t, os.Mkdir(dir, 0700))
					marker = filepath.Join(dir, "do-not-remove")
					must(t, os.WriteFile(marker, []byte("keep"), 0600))
				case "conflicting-stage":
					sim.oldSeal(t, other)
				}
				return nil
			})
			if err == nil || !absent(c.prep(op.RootfsSHA256)) || len(h.calls) != 0 {
				t.Fatal("unsafe stage committed")
			}
			switch kind {
			case "cancel", "failed-import":
				if kind == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatal("cancellation not propagated", err)
				}
				must(t, c.WithPreparedMapping(t.Context(), other.RootfsSHA256, shifted.UIDBase, shifted.GIDBase, guest))
			case "conflicting-stage":
				_, err = c.CheckPrepared(t.Context(), other.RootfsSHA256, shifted.UIDBase, shifted.GIDBase)
				must(t, err)
			default:
				data, err := os.ReadFile(marker)
				if err != nil || string(data) != "keep" {
					t.Fatal("unrelated directory removed")
				}
				if _, err = c.Receiver(t.Context(), shifted.UIDBase, shifted.GIDBase); err == nil {
					t.Fatal("orphan silently ignored")
				}
			}
		})
	}
}

func TestReservationInventoryBound(t *testing.T) {
	c, h, op := fixture(t)
	dir := filepath.Join(c.root, "prepared")
	for i := 0; i < maxSlots; i++ {
		must(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%05d", i)), nil, 0600))
	}
	names, err := boundedNames(dir, maxSlots)
	if err != nil || len(names) != maxSlots {
		t.Fatal("directory pagination truncated")
	}
	must(t, os.WriteFile(filepath.Join(dir, "extra"), nil, 0600))
	if _, err = boundedNames(dir, maxSlots); err == nil {
		t.Fatal("ignored entry past limit")
	}
	if err = c.WithPreparedMapping(t.Context(), op.RootfsSHA256, shifted.UIDBase, shifted.GIDBase, func(string) error {
		t.Fatal("overflow reached importer")
		return nil
	}); err == nil || len(h.calls) != 0 {
		t.Fatal("inventory over bound admitted")
	}
}
