package lxclocal

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Retain the old inode so the replacement cannot accidentally recycle it.
// Matching bytes in another file do not mean that our flock or intent moved.
func replaceNativeFile(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	must(t, os.Rename(path, path+".retained"))
	must(t, os.WriteFile(path, b, 0600))
}

func nativeAction(t *testing.T, stage string) (*Client, *fakeHost, Request) {
	t.Helper()
	c, h, op := created(t)
	if stage != "start" {
		run(t, c, op)
		op.Action = "stop"
		if stage == "restart" {
			run(t, c, op)
			op.Action = "start"
		}
	}
	return c, h, op
}

func TestNativeApprovalNeedsSameStoreAndRecord(t *testing.T) {
	for _, change := range []string{"lock", "record", "records-directory"} {
		t.Run(change, func(t *testing.T) {
			c, h, op := created(t)
			ctx := t.Context()
			reviewed, err := c.Snapshot(ctx, op)
			must(t, err)
			path := c.meta(op.ID, ".json")
			switch change {
			case "lock":
				replaceNativeFile(t, filepath.Join(c.root, ".lock"))
			case "record":
				replaceNativeFile(t, path)
			case "records-directory":
				dir := filepath.Dir(path)
				must(t, os.Rename(dir, dir+".prior"))
				must(t, os.Mkdir(dir, 0700))
				must(t, os.Rename(filepath.Join(dir+".prior", filepath.Base(path)), path))
			}
			got, err := c.CompareAndRunBefore(ctx, op, reviewed, time.Now().Add(30*time.Second))
			if !errors.Is(err, ErrChanged) || got != (Status{}) || len(h.writes()) != 1 || !absent(c.meta(op.ID, ".pending")) {
				t.Fatalf("stale consent used: err=%v actions=%v", err, h.writes())
			}
		})
	}
}

func TestNativeDispatchRechecksAfterLastInfo(t *testing.T) {
	for _, stage := range []string{"start", "stop", "restart"} {
		for _, change := range []string{"config", "lock", "record", "marker", "readiness"} {
			t.Run(stage+"/"+change, func(t *testing.T) {
				c, h, op := nativeAction(t, stage)
				ctx := t.Context()
				reviewed, err := c.Snapshot(ctx, op)
				must(t, err)
				writes, trigger := len(h.writes()), h.reads+4
				marker := c.meta(op.ID, ".pending")
				changed := false
				h.after = func(action string) {
					if action != "info" || h.reads != trigger {
						return
					}
					if absent(marker) {
						t.Fatal("not inside final pre-dispatch observation")
					}
					changed = true
					switch change {
					case "config":
						replaceNativeFile(t, filepath.Join(c.dir(op.ID), "config"))
					case "lock":
						replaceNativeFile(t, filepath.Join(c.root, ".lock"))
					case "record":
						replaceNativeFile(t, c.meta(op.ID, ".json"))
					case "marker":
						replaceNativeFile(t, marker)
					case "readiness":
						h.unready = true
					}
				}
				got, err := c.CompareAndRunBefore(ctx, op, reviewed, time.Now().Add(30*time.Second))
				if !changed || !errors.Is(err, ErrPending) || got != (Status{}) || len(h.writes()) != writes || absent(marker) {
					t.Fatalf("issued command after drift: err=%v actions=%v", err, h.writes())
				}
			})
		}
	}
}

func TestNativeDispatchDoesNotOverwriteChangedJournal(t *testing.T) {
	for _, stage := range []string{"start", "stop", "restart"} {
		t.Run(stage, func(t *testing.T) {
			c, h, op := nativeAction(t, stage)
			ctx := t.Context()
			reviewed, err := c.Snapshot(ctx, op)
			must(t, err)
			path := c.meta(op.ID, ".json")
			var observed record
			must(t, c.readJSON(path, &observed))
			observed.Revision += 2
			writes := len(h.writes())
			h.after = func(action string) {
				if action == op.Action {
					must(t, writeJSON(path, observed, true))
				}
			}
			got, err := c.CompareAndRunBefore(ctx, op, reviewed, time.Now().Add(30*time.Second))
			var saved record
			must(t, c.readJSON(path, &saved))
			if !errors.Is(err, ErrPending) || got != (Status{}) || len(h.writes()) != writes+1 || absent(c.meta(op.ID, ".pending")) || saved != observed {
				t.Fatalf("overwrote journal after dispatch: err=%v revision=%d", err, saved.Revision)
			}
		})
	}
}

func TestNativeInspectRefusesDriftDuringLastReadback(t *testing.T) {
	for _, change := range []string{"record", "intent", "lock"} {
		t.Run(change, func(t *testing.T) {
			c, h, op := created(t)
			trigger := h.reads + 2
			h.after = func(action string) {
				if action != "info" || h.reads != trigger {
					return
				}
				switch change {
				case "record":
					replaceNativeFile(t, c.meta(op.ID, ".json"))
				case "intent":
					must(t, os.WriteFile(c.meta(op.ID, ".pending"), []byte("incomplete"), 0600))
				case "lock":
					replaceNativeFile(t, filepath.Join(c.root, ".lock"))
				}
			}
			if got, err := c.Inspect(t.Context(), op.ID); err == nil || got != (Evidence{}) || len(h.writes()) != 1 {
				t.Fatal("issued a settled observation after drift")
			}
		})
	}
}

// No change to the v1 destination receipt used by the seed and restore tools.
func TestNativeReceiverDigestCompatible(t *testing.T) {
	c, _, op := fixture(t)
	m := op.Mapping
	got, err := c.Receiver(t.Context(), m.UIDBase, m.GIDBase)
	must(t, err)
	var keys [6]inode
	for i, path := range []string{c.guestDir(m), c.root, filepath.Join(c.root, "prepared"), filepath.Join(c.root, "records"), filepath.Join(c.root, "instances"), filepath.Join(c.root, ".lock")} {
		st, err := os.Lstat(path)
		must(t, err)
		keys[i] = node(st)
	}
	expected := hash(struct {
		Domain    string
		Mapping   Mapping
		Locations [6]inode
	}{"fnos-lxc-receiver/v1", m, keys})
	if got != expected {
		t.Fatal("changed existing destination digest")
	}
}

func TestNativeCreateRequiresSameLeaseAtDispatch(t *testing.T) {
	for _, stage := range []string{"before", "after"} {
		t.Run(stage, func(t *testing.T) {
			c, h, op := prepared(t)
			ctx := t.Context()
			snap, err := c.Snapshot(ctx, op)
			must(t, err)
			lock := filepath.Join(c.root, ".lock")
			changed := false
			drift := func() {
				if changed || absent(c.dir(op.ID)) {
					return
				}
				replaceNativeFile(t, lock)
				changed = true
			}
			if stage == "before" {
				h.preflight = drift
			} else {
				h.after = func(action string) {
					if action == "create" {
						drift()
					}
				}
			}
			got, err := c.CompareAndRunBefore(ctx, op, snap, time.Now().Add(30*time.Second))
			if !changed || !errors.Is(err, ErrPending) || got != (Status{}) ||
				(len(h.writes()) != 0) != (stage == "after") || absent(c.meta(op.ID, ".pending")) ||
				!absent(c.meta(op.ID, ".json")) || absent(filepath.Join(c.prep(op.RootfsSHA256), "rootfs")) {
				t.Fatalf("uncertain create moved a disk or lost a barrier: err=%v actions=%v", err, h.writes())
			}
		})
	}
}

func TestNativeFinalReadbackMustKeepExactMarkerAndCommittedRecord(t *testing.T) {
	for _, stage := range []string{"create", "start", "stop", "restart"} {
		for _, ext := range []string{".pending", ".json"} {
			t.Run(stage+ext, func(t *testing.T) {
				var c *Client
				var h *fakeHost
				var op Request
				if stage == "create" {
					c, h, op = prepared(t)
				} else {
					c, h, op = nativeAction(t, stage)
				}
				ctx := t.Context()
				reviewed, err := c.Snapshot(ctx, op)
				must(t, err)
				prior := len(h.writes())
				seen := 0
				h.after = func(action string) {
					if action != "info" || len(h.writes()) == prior {
						return
					}
					seen++
					if seen == 4 {
						replaceNativeFile(t, c.meta(op.ID, ext))
					}
				}
				got, err := c.CompareAndRunBefore(ctx, op, reviewed, time.Now().Add(30*time.Second))
				if seen != 4 || !errors.Is(err, ErrPending) || got != (Status{}) ||
					len(h.writes()) != prior+1 || absent(c.meta(op.ID, ".pending")) || absent(c.meta(op.ID, ".json")) {
					t.Fatalf("settled despite replaced metadata: err=%v actions=%v", err, h.writes())
				}
			})
		}
	}
}
