package lxcseed

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestRejectArgumentsBeforeReadingSource(t *testing.T) {
	loc := sandbox(t)
	for name, change := range map[string]func(*Request){
		"uid":          func(r *Request) { r.UIDBase = 65535 },
		"gid":          func(r *Request) { r.GIDBase = 0 },
		"uid-overflow": func(r *Request) { r.UIDBase = math.MaxUint32 - 65535 },
		"gid-overflow": func(r *Request) { r.GIDBase = math.MaxUint32 },
		"mac":          func(r *Request) { r.Network.MAC = "02:AB:CD:10:20:30" },
		"group":        func(r *Request) { r.Network.MAC = "03:ab:cd:10:20:30" },
		"mode":         func(r *Request) { r.Network.AddressMode = "manual" },
		"ip":           func(r *Request) { r.Network.Address = "1.1.1.1/24" },
		"gateway":      func(r *Request) { r.Network.Gateway = "::1" },
		"dns":          func(r *Request) { r.Network.DNS = []string{"1.1.1.1"} },
		"count":        func(r *Request) { r.Network.DNS = []string{"a", "b", "c", "d"} },
		"long":         func(r *Request) { r.Network.DNS = []string{strings.Repeat("x", 16)} },
	} {
		t.Run(name, func(t *testing.T) {
			r := testRequest()
			change(&r)
			if _, e := loc.inspect(context.Background(), r); e != ErrRequest {
				t.Fatal("invalid data consulted seed", e)
			}
		})
	}
	reject := lease(func(context.Context, string, uint32, uint32, func(string) error) error {
		t.Fatal("unexpected admission")
		return nil
	})
	for _, digest := range []string{"", "x", strings.ToUpper(SourceSHA256), strings.Repeat("x", 64), " " + SourceSHA256} {
		if _, e := loc.prepare(context.Background(), reject, testRequest(), digest); e != ErrApproval {
			t.Fatal("malformed approval", e)
		}
	}
	if _, e := loc.prepare(context.Background(), nil, testRequest(), SourceSHA256); e != ErrLocal {
		t.Fatal("missing owner", e)
	}
	if _, e := loc.inspect(nil, testRequest()); e != ErrRequest {
		t.Fatal("nil context", e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := loc.inspect(ctx, testRequest()); e != context.Canceled {
		t.Fatal("ignored cancellation", e)
	}
	if os.Geteuid() != 0 {
		if _, e := Inspect(ctx, testRequest()); e != ErrLocal {
			t.Fatal("unprivileged Inspect")
		}
		if _, e := Prepare(ctx, reject, testRequest(), SourceSHA256); e != ErrLocal {
			t.Fatal("unprivileged Prepare")
		}
	}
}

// The compressed bytes are invalid by construction. These tests concern
// descriptor, ownership and inode constraints before consumption.
func sparseFile(t *testing.T, p string) {
	t.Helper()
	f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	must(t, e)
	must(t, f.Truncate(compressedSize))
	must(t, f.Close())
}

func TestApprovedSlotIsNotApplicationCache(t *testing.T) {
	for _, kind := range []string{"absent", "sibling", "hardlink", "symlink", "ancestor-link", "file-mode", "dir-mode", "ancestor-mode", "wrong-owner", "fifo", "size", "wrong-sha", "nonfile"} {
		t.Run(kind, func(t *testing.T) {
			l := sandbox(t)
			p := seedPath(l)
			dir := filepath.Dir(p)
			switch kind {
			case "absent":
			case "sibling":
				sparseFile(t, p+".other")
			case "nonfile":
				must(t, os.Mkdir(p, 0700))
			case "fifo":
				must(t, syscall.Mkfifo(p, 0400))
			case "size":
				must(t, os.WriteFile(p, []byte("small"), 0400))
			case "symlink":
				sparseFile(t, p+".file")
				must(t, os.Symlink(p+".file", p))
			default:
				sparseFile(t, p)
				switch kind {
				case "hardlink":
					must(t, os.Link(p, p+".also"))
				case "ancestor-link":
					must(t, os.Rename(dir, dir+".real"))
					must(t, os.Symlink(dir+".real", dir))
				case "file-mode":
					must(t, os.Chmod(p, 0600))
				case "dir-mode":
					must(t, os.Chmod(dir, 0750))
				case "ancestor-mode":
					must(t, os.Chmod(filepath.Dir(dir), 0770))
				case "wrong-owner":
					l.admin.uid++
				}
			}
			if b, _, e := l.readSeed(context.Background()); e != ErrSeed || len(b) != 0 {
				t.Fatalf("invalid input accepted: %v", e)
			}
		})
	}
}

func TestOnlyAnEmptyPrivateNativeStage(t *testing.T) {
	for _, kind := range []string{"old-root", "extra", "callback-alias", "parent-alias", "permissions", "nonempty", "existing-link", "canceled", "prepared", "moved", "linked-member"} {
		t.Run(kind, func(t *testing.T) {
			l := sandbox(t)
			root := scratch(t, l)
			stage := filepath.Dir(root)
			outside := t.TempDir()
			must(t, os.Chmod(outside, 0700))
			sentinel := filepath.Join(outside, "untouched")
			must(t, os.WriteFile(sentinel, []byte("untouched"), 0600))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tr := simpleTree()
			switch kind {
			case "old-root":
				root = outside
			case "extra":
				must(t, os.WriteFile(filepath.Join(stage, "other"), []byte("not ours"), 0600))
			case "callback-alias":
				must(t, os.Rename(root, root+".empty"))
				must(t, os.Symlink(outside, root))
			case "parent-alias":
				must(t, os.Rename(stage, stage+".empty"))
				must(t, os.Symlink(stage+".empty", stage))
			case "permissions":
				must(t, os.Chmod(root, 0750))
			case "nonempty":
				must(t, os.WriteFile(filepath.Join(root, "data"), []byte("do not replace"), 0600))
			case "existing-link":
				must(t, os.Symlink(outside, filepath.Join(root, "etc")))
			case "canceled":
				cancel()
			case "prepared":
				dest := filepath.Join(filepath.Dir(stage), SourceSHA256)
				must(t, os.Rename(stage, dest))
				root = filepath.Join(dest, "rootfs")
			case "moved":
				d, e := l.fresh(root)
				must(t, e)
				defer d.Close()
				dest := filepath.Join(filepath.Dir(stage), ".tmp")
				must(t, os.Rename(root, dest))
				must(t, os.Mkdir(root, 0700))
				if l.sameRoot(root, d) {
					t.Fatal("root entry changed undetected")
				}
				return
			case "linked-member":
				tr["config/child"] = node{"file", 0644, []byte("unexpected")}
			}
			if e := l.materialize(ctx, root, tr, l.admin); e == nil {
				t.Fatal("unsafe output accepted")
			}
			got, e := os.ReadFile(sentinel)
			must(t, e)
			if string(got) != "untouched" {
				t.Fatal("sentinel changed")
			}
			names, e := os.ReadDir(outside)
			must(t, e)
			if len(names) != 1 {
				t.Fatal("wrote to another directory")
			}
		})
	}
}

// Exercise the internal lease transaction with a synthetic in-memory plan
// and current-user ownership. No public path can submit a plan, source stamp,
// location, scratch path or owner override. Actual sub-ID delegation is NOT
// exercised by this test. The pinned fixture tests separately check Inspect.
func syntheticPlan(t *testing.T, l locations) plan {
	t.Helper()
	sparseFile(t, seedPath(l))
	d, e := l.directory(seedDir)
	must(t, e)
	defer d.Close()
	_, stamp, e := l.sourceStat(d)
	must(t, e)
	tr := simpleTree()
	return plan{Recipe{Schema: schema, UIDBase: l.admin.uid, GIDBase: l.admin.gid, Derived: inventory(tr, l.admin)}, tr, stamp}
}

func TestLeaseNeverIssuesPrematureReceipt(t *testing.T) {
	for _, kind := range []string{"ok", "declined", "no-callback", "repeat", "postcheck", "late", "cancel", "file-swap", "content-change", "wrong-receipt", "rename", "map-rejected", "ignored-error"} {
		t.Run(kind, func(t *testing.T) {
			l := sandbox(t)
			p := syntheticPlan(t, l)
			root := scratch(t, l)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var late func(string) error
			denied := errors.New("mapping admission failed")
			runtime := lease(func(_ context.Context, d string, u, g uint32, run func(string) error) error {
				if d != p.recipe.Fingerprint() || u != l.admin.uid || g != l.admin.gid {
					t.Fatal("binding changed")
				}
				switch kind {
				case "declined":
					return denied
				case "no-callback":
					return nil
				case "late":
					late = run
					return nil
				case "cancel":
					cancel()
				case "file-swap":
					p := seedPath(l)
					must(t, os.Rename(p, p+".old"))
					sparseFile(t, p)
				case "content-change":
					p.tree["bin/busybox"] = node{"file", 0755, []byte("modified!")}
				case "wrong-receipt":
					must(t, os.Chmod(seedPath(l), 0600))
				case "rename":
					must(t, os.Rename(filepath.Dir(root), filepath.Dir(root)+".moved"))
				case "map-rejected":
					return denied
				case "ignored-error":
					_ = run(filepath.Dir(root))
					return nil
				}
				if e := run(root); e != nil {
					return e
				}
				if kind == "repeat" {
					_ = run(root)
				}
				if kind == "postcheck" {
					return denied
				}
				return nil
			})
			got, e := l.publish(ctx, runtime, p)
			if kind == "ok" {
				must(t, e)
				if got != p.recipe {
					t.Fatal("wrong receipt")
				}
				b, e := os.ReadFile(filepath.Join(root, "bin/busybox"))
				must(t, e)
				if string(b) != "data only" {
					t.Fatal("content mismatch")
				}
				return
			}
			if e == nil || got != (Recipe{}) {
				t.Fatal("positive receipt despite uncertainty", e)
			}
			if late != nil && late(root) == nil {
				t.Fatal("late callback allowed")
			}
			if kind != "repeat" && kind != "postcheck" && kind != "rename" {
				list, e := os.ReadDir(root)
				must(t, e)
				if len(list) != 0 {
					t.Fatal("unexpected staging writes")
				}
			}
		})
	}
}
