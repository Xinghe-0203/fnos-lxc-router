package lxclocal

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	req "fnos-router/internal/offlinerequest"
)

func nicStore(c *Client) string {
	return filepath.Join(filepath.Dir(c.root), "fnos-router-nic")
}

func TestDiskOnlyStartWithoutHold(t *testing.T) {
	for _, name := range []string{"absent", "empty"} {
		t.Run(name, func(t *testing.T) {
			c, h, op := created(t)
			dir := nicStore(c)
			if name == "empty" {
				must(t, os.Mkdir(dir, 0700))
			}
			cfg := filepath.Join(c.dir(op.ID), "config")
			before, err := os.ReadFile(cfg)
			must(t, err)
			got := run(t, c, op)
			after, err := os.ReadFile(cfg)
			must(t, err)
			if got.State != "running" || len(h.writes()) != 2 || !bytes.Equal(before, after) ||
				!bytes.Contains(after, []byte("lxc.net.0.type = empty\n")) {
				t.Fatal("ordinary disk-only start changed")
			}
			if name == "absent" {
				if !absent(dir) {
					t.Fatal("provisioned a NIC store")
				}
			} else if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Fatal("wrote to NIC store")
			}
		})
	}
}

func TestDiskOnlyStartRejectsNICUncertainty(t *testing.T) {
	for _, name := range []string{"truncated", "empty", "unreadable", "dangling", "fifo", "directory", "profile-pending", "unknown", "bad-profile", "bad-mode", "not-dir", "linked-store", "busy"} {
		t.Run(name, func(t *testing.T) {
			c, h, op := created(t)
			dir := nicStore(c)
			marker := filepath.Join(dir, ".activation-pending")
			must(t, os.Mkdir(dir, 0700))
			snap, err := c.Snapshot(t.Context(), op)
			must(t, err)
			want := ErrPending
			switch name {
			case "truncated":
				must(t, os.WriteFile(marker, []byte("{"), 0600))
			case "empty":
				must(t, os.WriteFile(marker, nil, 0600))
			case "unreadable":
				must(t, os.WriteFile(marker, []byte("private"), 0000))
			case "dangling":
				must(t, os.Symlink("missing", marker))
			case "fifo":
				must(t, syscall.Mkfifo(marker, 0600))
			case "directory":
				must(t, os.Mkdir(marker, 0700))
			case "profile-pending":
				marker = filepath.Join(dir, ".pending")
				must(t, os.WriteFile(marker, nil, 0600))
			case "unknown", "bad-profile":
				want = ErrOwnership
				marker = filepath.Join(dir, "unexpected")
				if name == "bad-profile" {
					marker = filepath.Join(dir, op.ID+".json")
				}
				must(t, os.WriteFile(marker, []byte("{}"), 0600))
			case "bad-mode":
				want, marker = ErrOwnership, dir
				must(t, os.Chmod(dir, 0750))
			case "not-dir", "linked-store":
				want, marker = ErrOwnership, dir
				must(t, os.Rename(dir, dir+".prior"))
				if name == "not-dir" {
					must(t, os.WriteFile(dir, nil, 0600))
				} else {
					must(t, os.Symlink(dir+".prior", dir))
				}
			case "busy":
				want, marker = ErrBusy, dir
				f, err := os.Open(dir)
				must(t, err)
				defer f.Close()
				must(t, syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
			}
			prior, err := os.Lstat(marker)
			must(t, err)
			calls := len(h.calls)
			if got, err := c.Snapshot(t.Context(), op); got != (Snapshot{}) || !errors.Is(err, want) {
				t.Fatal("admitted a review despite NIC uncertainty", err)
			}
			fresh := *c
			if got, err := fresh.CompareAndRunBefore(t.Context(), op, snap, time.Now().Add(30*time.Second)); got != (Status{}) || !errors.Is(err, want) {
				t.Fatal("old approval bypassed NIC interlock", err)
			}
			now, err := os.Lstat(marker)
			if err != nil || !unchanged(prior, now) || len(h.calls) != calls || !absent(c.meta(op.ID, ".pending")) {
				t.Fatal("modified evidence or issued a native call")
			}
		})
	}
}

func TestNICHoldDoesNotBlockInspectOrNormalStop(t *testing.T) {
	c, h, op := created(t)
	run(t, c, op)
	dir := nicStore(c)
	must(t, os.Mkdir(dir, 0700))
	p := filepath.Join(dir, ".activation-pending")
	must(t, os.WriteFile(p, []byte("unknown"), 0600))
	if e, err := c.Inspect(t.Context(), op.ID); err != nil || e.State != "running" || !e.NoNIC {
		t.Fatal("offline observation lost", err)
	}
	run(t, c, Request{Action: "status", ID: op.ID})
	if status := run(t, c, Request{Action: "stop", ID: op.ID}); status.State != "stopped" || len(h.writes()) != 3 {
		t.Fatal("normal stop blocked")
	}
	if _, err := c.Snapshot(t.Context(), op); err != ErrPending {
		t.Fatal("restarted with unresolved NIC evidence", err)
	}
	raw, err := os.ReadFile(p)
	must(t, err)
	if string(raw) != "unknown" {
		t.Fatal("consumed NIC marker")
	}
}

func TestDiskOnlyStartInterlockRechecks(t *testing.T) {
	for _, name := range []string{"review", "before-native-intent", "before-dispatch", "new-store", "after-dispatch", "directory-swap"} {
		t.Run(name, func(t *testing.T) {
			c, h, op := created(t)
			dir := nicStore(c)
			if name != "new-store" {
				must(t, os.Mkdir(dir, 0700))
			}
			snap, err := c.Snapshot(t.Context(), op)
			must(t, err)
			trigger := h.reads + 4 // final observation before dispatch
			if name == "review" || name == "before-native-intent" {
				trigger = h.reads + 2
			}
			if name == "after-dispatch" {
				trigger = h.reads + 6
			}
			var path string
			h.after = func(action string) {
				if action != "info" || h.reads != trigger || path != "" {
					return
				}
				if name == "new-store" {
					must(t, os.Mkdir(dir, 0700))
				}
				path = filepath.Join(dir, ".activation-pending")
				must(t, os.WriteFile(path, []byte("interrupted"), 0600))
				if name == "directory-swap" {
					must(t, os.Rename(dir, dir+".held"))
					must(t, os.Mkdir(dir, 0700))
					path = filepath.Join(dir+".held", ".activation-pending")
				}
			}
			if name == "review" {
				if got, err := c.Snapshot(t.Context(), op); got != (Snapshot{}) || err != ErrPending {
					t.Fatal("stale snapshot returned", err)
				}
			} else if got, err := c.CompareAndRun(t.Context(), op, snap); got != (Status{}) || err != ErrPending {
				t.Fatal("claimed a settled result", err)
			}
			b, err := os.ReadFile(path)
			must(t, err)
			if string(b) != "interrupted" || h.running != (name == "after-dispatch") || absent(c.meta(op.ID, ".pending")) != (name == "review" || name == "before-native-intent") {
				t.Fatal("issued an avoidable start, lost evidence or invented a rollback")
			}
		})
	}
}

func TestDiskOnlyStartPinsAndLocksExistingNICDirectory(t *testing.T) {
	c, h, op := created(t)
	dir := nicStore(c)
	must(t, os.Mkdir(dir, 0700))
	snap, err := c.Snapshot(t.Context(), op)
	must(t, err)
	must(t, os.Rename(dir, dir+".original"))
	must(t, os.Mkdir(dir, 0700))
	if got, err := c.CompareAndRun(t.Context(), op, snap); got != (Status{}) || err != ErrChanged || !absent(c.meta(op.ID, ".pending")) {
		t.Fatal("approval survived NIC store replacement", err)
	}
	other, err := os.Open(dir)
	must(t, err)
	defer other.Close()
	checked := 0
	h.after = func(action string) {
		if err := syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != syscall.EWOULDBLOCK {
			t.Fatal("NIC lock lost during native operation", action, err)
		}
		checked++
	}
	run(t, c, op)
	if checked == 0 {
		t.Fatal("missed native calls")
	}
	must(t, syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
}

func TestDiskOnlyStartRequiresFreshReviewAfterCatalogDrift(t *testing.T) {
	for _, name := range []string{"provisioned", "moved", "timestamp"} {
		t.Run(name, func(t *testing.T) {
			c, h, op := created(t)
			dir := nicStore(c)
			if name != "provisioned" {
				must(t, os.Mkdir(dir, 0700))
			}
			approved, err := c.Snapshot(t.Context(), op)
			must(t, err)
			switch name {
			case "provisioned":
				must(t, os.Mkdir(dir, 0700))
			case "moved":
				must(t, os.Rename(dir, dir+".old"))
			case "timestamp":
				when := time.Unix(100, 0)
				must(t, os.Chtimes(dir, when, when))
			}
			if got, err := c.CompareAndRun(t.Context(), op, approved); err != ErrChanged || got != (Status{}) || len(h.writes()) != 1 || !absent(c.meta(op.ID, ".pending")) {
				t.Fatal("stale directory approval used", err)
			}
		})
	}
}

func TestDiskOnlyStartReleasesNICLockOnNativeContention(t *testing.T) {
	c, _, op := created(t)
	dir := nicStore(c)
	must(t, os.Mkdir(dir, 0700))
	native, err := os.Open(filepath.Join(c.root, ".lock"))
	must(t, err)
	defer native.Close()
	must(t, syscall.Flock(int(native.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	if got, err := c.Snapshot(t.Context(), op); got != (Snapshot{}) || err != ErrBusy {
		t.Fatal("bypassed native contention", err)
	}
	nic, err := os.Open(dir)
	must(t, err)
	defer nic.Close()
	must(t, syscall.Flock(int(nic.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
}

func TestDiskOnlyStartReviewCannotOverrideNICHold(t *testing.T) {
	for _, phase := range []string{"during-confirmation", "after-validation"} {
		t.Run(phase, func(t *testing.T) {
			c, h, op := created(t)
			dir := nicStore(c)
			must(t, os.Mkdir(dir, 0700))
			marker := filepath.Join(dir, ".activation-pending")
			ctx := t.Context()
			until := time.Now().Add(req.MaxAge)
			original, err := c.Snapshot(ctx, op)
			must(t, err)
			slot, ticket, err := req.Open(ctx, req.Start, req.Local{
				Read: func(ctx context.Context, a req.Action) (req.Snapshot, error) {
					got, err := c.Snapshot(ctx, op)
					if err != nil || got != original || a != req.Start {
						return req.Snapshot{}, req.ErrUnavailable
					}
					return req.Snapshot{Identity: got.Identity, Revision: got.Revision, State: got.State, NoPending: true, Unheld: true}, nil
				},
				Ask: func(_ context.Context, r req.Review) (req.Decision, error) {
					if phase == "during-confirmation" {
						must(t, os.WriteFile(marker, []byte("pending"), 0600))
					}
					return req.Decision{Item: r, Confirmed: true}, nil
				},
			})
			must(t, err)
			proposal, err := req.Proposal(ticket, req.Start)
			must(t, err)
			must(t, slot.Submit(proposal))
			if phase == "during-confirmation" {
				if err := slot.Validate(ctx); err != req.ErrUnavailable {
					t.Fatal("accepted stale confirmation", err)
				}
			} else {
				must(t, slot.Validate(ctx))
				must(t, os.WriteFile(marker, []byte("pending"), 0600))
			}
			if got, err := c.CompareAndRunBefore(ctx, op, original, until); err != ErrPending || got != (Status{}) || len(h.writes()) != 1 || !absent(c.meta(op.ID, ".pending")) || absent(marker) {
				t.Fatal("approval overrode the owner's independent check", err)
			}
		})
	}
}
