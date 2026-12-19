package lxclocal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"fnos-router/internal/lxcnic"
)

// No real ID changes. The emulated host checks reserved group ownership;
// publication, modes, fsync, directory FDs, identity and locks are real.
type isolatedInitializer struct {
	*fakeHost
	assign func(d *os.File) error
}

func (h *isolatedInitializer) trustParent(root string) error { return h.trusted(root) }
func (h *isolatedInitializer) assignGuest(d *os.File, m Mapping) error {
	if d.Name() != h.client.guestDir(shifted) || m != shifted {
		return ErrOwnership
	}
	if h.assign != nil {
		return h.assign(d)
	}
	return nil
}

func freshInitFixture(t *testing.T) (*Client, *isolatedInitializer) {
	t.Helper()
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0700))
	h := &isolatedInitializer{fakeHost: &fakeHost{t: t}}
	c := &Client{root: filepath.Join(dir, "native"), owner: uint32(os.Geteuid()), host: h}
	h.client = c
	return c, h
}

func permitInit() bool { return true }

func TestInitializeFreshStorageRoundTrip(t *testing.T) {
	c, h := freshInitFixture(t)
	h.assign = func(d *os.File) error {
		// No runtime operation can see a partly prepared metadata tree.
		if !absent(filepath.Join(c.root, ".lock")) || absent(filepath.Join(c.root, initLease)) ||
			c.CheckFreshSetup(t.Context(), shifted) == nil {
			t.Fatal("published too early")
		}
		return nil
	}
	asks := 0
	confirm := func() bool { asks++; return true }
	created, err := c.InitFreshStorage(t.Context(), shifted, confirm, permitInit)
	if !created || err != nil || !absent(filepath.Join(c.root, initLease)) || len(h.calls) > 0 {
		t.Fatal("first installation", created, err)
	}
	must(t, c.CheckFreshSetup(t.Context(), shifted))
	before := diskInventory(t, c)
	created, err = c.InitFreshStorage(t.Context(), shifted, confirm, permitInit)
	if created || err != nil || asks != 1 || diskInventory(t, c) != before {
		t.Fatal("replaced an existing clean installation", created, err)
	}
	lease, err := openRaw(filepath.Join(c.root, ".lock"))
	must(t, err)
	t.Cleanup(func() { _ = lease.Close() })
	must(t, syscall.Flock(int(lease.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	if ok, err := c.InitFreshStorage(t.Context(), shifted, confirm, permitInit); ok || err != ErrBusy || asks != 1 || diskInventory(t, c) != before {
		t.Fatal("ignored current owner", err)
	}
	must(t, lease.Close())
	// Exercise the actual next API with only fake mapping and no guest execution.
	must(t, c.WithPreparedMapping(t.Context(), digest("local immutable bytes"), shifted.UIDBase, shifted.GIDBase, guest))
	before = diskInventory(t, c)
	if ok, err := c.InitFreshStorage(t.Context(), shifted, confirm, permitInit); ok || err == nil || asks != 1 || diskInventory(t, c) != before || len(h.calls) > 0 {
		t.Fatal("changed an occupied store", err)
	}
}

func TestInitializeFreshStorageRejectsPriorConflictWithoutWrites(t *testing.T) {
	for _, tc := range []string{"dirty-root", "old-stage", "foreign-guest", "guest", "nic", "dangling", "linked-guest",
		"unsafe-parent", "mounted", "runtime", "cancel", "decline", "operator-changed", "preflight-changed", "concurrent-creation"} {
		t.Run(tc, func(t *testing.T) {
			c, h := freshInitFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			makeDir := func(name string) { must(t, os.Mkdir(name, 0700)) }
			switch tc {
			case "dirty-root":
				makeDir(c.root)
				must(t, os.WriteFile(filepath.Join(c.root, "data"), []byte("private"), 0600))
			case "old-stage":
				makeDir(c.root)
				must(t, os.WriteFile(filepath.Join(c.root, initLease), nil, 0600))
			case "foreign-guest":
				makeDir(c.root + "-guest-12345")
			case "guest":
				makeDir(c.guestDir(shifted))
			case "nic":
				makeDir(filepath.Join(filepath.Dir(c.root), lxcnic.DirectoryName))
			case "dangling":
				must(t, os.Symlink("unknown", c.root))
			case "linked-guest":
				must(t, os.Symlink("unknown", c.guestDir(shifted)))
			case "unsafe-parent":
				must(t, os.Chmod(filepath.Dir(c.root), 0770))
			case "mounted":
				h.fsMounted = true
			case "runtime":
				h.unready = true
			case "cancel":
				cancel()
			}
			before := diskInventory(t, c)
			asked := false
			challenge := func() bool {
				asked = true
				switch tc {
				case "decline":
					return false
				case "preflight-changed":
					h.unready = true
				case "operator-changed":
				case "concurrent-creation":
					makeDir(c.root)
					before = diskInventory(t, c)
				default:
					t.Fatal("pre-existing conflict reached confirmation")
				}
				return true
			}
			ok, err := c.InitFreshStorage(ctx, shifted, challenge, func() bool { return !(tc == "operator-changed" && asked) })
			if ok || err == nil || diskInventory(t, c) != before || len(h.calls) > 0 {
				t.Fatal("overwrote or accepted conflict", err)
			}
		})
	}
}

func TestInitializeFreshStorageInterrupted(t *testing.T) {
	for _, tc := range []string{"group", "stale", "cancel", "guest-swap", "occupied-guest", "replace-stage", "competing-root", "post-publish"} {
		t.Run(tc, func(t *testing.T) {
			c, h := freshInitFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			assigned := false
			h.assign = func(g *os.File) error {
				assigned = true
				switch tc {
				case "group":
					return errors.New("no group change permitted")
				case "cancel":
					cancel()
				case "guest-swap":
					must(t, os.Rename(g.Name(), g.Name()+".held"))
					must(t, os.Mkdir(g.Name(), 0700))
				case "occupied-guest":
					must(t, os.WriteFile(filepath.Join(g.Name(), "private"), []byte("existing"), 0600))
				case "replace-stage":
					must(t, os.Rename(c.root, c.root+".held"))
					must(t, os.Mkdir(c.root, 0700))
				case "competing-root":
					must(t, os.WriteFile(filepath.Join(c.root, ".lock"), []byte("existing"), 0600))
				}
				return nil
			}
			current := func() bool {
				return !(tc == "stale" && assigned || tc == "post-publish" && !absent(filepath.Join(c.root, ".lock")))
			}
			ok, err := c.InitFreshStorage(ctx, shifted, permitInit, current)
			if ok || err != ErrPending || !assigned || len(h.calls) != 0 {
				t.Fatal("reported success after interruption", err)
			}
			if tc == "post-publish" {
				// The complete layout, but never partial metadata, may have
				// reached disk before loss of the final acknowledgment.
				must(t, c.CheckFreshSetup(t.Context(), shifted))
				return
			}
			if (tc != "replace-stage" && absent(filepath.Join(c.root, initLease))) || (tc != "competing-root" && !absent(filepath.Join(c.root, ".lock"))) {
				t.Fatal("lost private hold or exposed partial data")
			}
			if tc == "guest-swap" || tc == "cancel" || tc == "occupied-guest" {
				st, e := os.Lstat(c.guestDir(shifted))
				if e != nil || st.Mode() != os.ModeDir|0700 {
					t.Fatal("modified replacement")
				}
			}
			if tc == "competing-root" {
				b, e := os.ReadFile(filepath.Join(c.root, ".lock"))
				if e != nil || string(b) != "existing" {
					t.Fatal("destroyed unrelated data")
				}
			}
			before := diskInventory(t, c)
			if ok, err := c.InitFreshStorage(t.Context(), shifted, permitInit, permitInit); ok || err == nil || before != diskInventory(t, c) {
				t.Fatal("reused interrupted operation", err)
			}
		})
	}
}

func TestInitializeFreshStorageConcurrent(t *testing.T) {
	c, _ := freshInitFixture(t)
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	confirm := func() bool { entered <- struct{}{}; <-release; return true }
	results := make(chan bool, 2)
	for range 2 {
		go func() {
			ok, err := c.InitFreshStorage(t.Context(), shifted, confirm, permitInit)
			if ok != (err == nil) {
				t.Error("invalid outcome", ok, err)
			}
			results <- ok
		}()
	}
	for range 2 {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("both operators should reach confirmation")
		}
	}
	close(release)
	if <-results == <-results {
		t.Fatal("expected one writer")
	}
	must(t, c.CheckFreshSetup(t.Context(), shifted))
}

func TestPublishStorageNeverOverwriteEvenEmptyDirectory(t *testing.T) {
	parent := t.TempDir()
	p, err := os.Open(parent)
	must(t, err)
	defer p.Close()
	for _, name := range []string{"old", "stage"} {
		must(t, os.Mkdir(filepath.Join(parent, name), 0700))
	}
	before := diskInventory(t, &Client{root: filepath.Join(parent, "old")})
	if publishStorage(p, "stage", "old") == nil || before != diskInventory(t, &Client{root: filepath.Join(parent, "old")}) {
		t.Fatal("replaced existing directory")
	}
}
