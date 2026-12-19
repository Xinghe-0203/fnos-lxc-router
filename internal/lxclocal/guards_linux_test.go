package lxclocal

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestGuestParentMustBeDedicated(t *testing.T) {
	for _, test := range []string{"listable", "public-traversal", "private-untraversable", "substitution", "reused", "missing", "symlink"} {
		t.Run(test, func(t *testing.T) {
			c, h, op := prepared(t)
			p := c.guestDir(op.Mapping)
			switch test {
			case "listable":
				must(t, os.Chmod(p, 0750))
			case "public-traversal":
				must(t, os.Chmod(p, 0711))
			case "private-untraversable":
				must(t, os.Chmod(p, 0700))
			case "reused":
				must(t, os.Mkdir(filepath.Join(p, "other"), 0700))
			case "missing":
				must(t, os.Rename(p, p+".old"))
			case "symlink":
				must(t, os.Rename(p, p+".old"))
				must(t, os.Symlink(p+".old", p))
			case "substitution":
				must(t, os.Rename(p, p+".old"))
				must(t, os.Mkdir(p, 0700))
				must(t, os.Chmod(p, 0710))
			}
			if _, err := c.Snapshot(t.Context(), op); !errors.Is(err, ErrOwnership) || len(h.calls) != 0 {
				t.Fatal("untrusted dedicated parent accepted")
			}
		})
	}
}

func TestPrepareRequiresVerifiedMappedGuest(t *testing.T) {
	for _, test := range []string{"reject-stream", "missing-init", "loop", "outside-target", "missing-shell", "no-release", "bad-ownership", "writable-root", "cross-root-hardlink", "fifo", "long-tree", "size", "xattr", "suid", "nested-mount", "extra-staging-file", "unsafe-runtime", "canceled"} {
		t.Run(test, func(t *testing.T) {
			c, h, op := fixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			err := c.WithPreparedMapping(ctx, op.RootfsSHA256, shifted.UIDBase, shifted.GIDBase, func(p string) error {
				must(t, guest(p))
				init := filepath.Join(p, "sbin/init")
				switch test {
				case "reject-stream":
					return errors.New("upstream digest mismatch")
				case "missing-init":
					return os.Remove(init)
				case "loop":
					must(t, os.Remove(init))
					return os.Symlink("init", init)
				case "outside-target":
					must(t, os.Remove(init))
					return os.Symlink("/not-a-guest-file", init)
				case "missing-shell":
					return os.Remove(filepath.Join(p, "bin/sh"))
				case "no-release":
					return os.Truncate(filepath.Join(p, "etc/openwrt_release"), 0)
				case "bad-ownership":
					h.badOwner = true
				case "writable-root":
					return os.Chmod(p, 0777)
				case "cross-root-hardlink":
					return os.Link(filepath.Join(p, "bin/busybox"), filepath.Join(t.TempDir(), "outside"))
				case "fifo":
					return syscall.Mkfifo(filepath.Join(p, "signal"), 0600)
				case "long-tree":
					return os.MkdirAll(filepath.Join(p, strings.Repeat("a/", maxDepth+1)), 0700)
				case "size":
					return os.Truncate(filepath.Join(p, "sbin/procd"), maxFile+1)
				case "xattr":
					err := syscall.Setxattr(filepath.Join(p, "sbin/procd"), "user.test", []byte("fixture"), 0)
					if err != nil {
						t.Skip("filesystem xattrs unavailable")
					}
				case "suid":
					return os.Chmod(filepath.Join(p, "sbin/procd"), os.ModeSetuid|0755)
				case "nested-mount":
					h.fsMounted = true
				case "extra-staging-file":
					return os.WriteFile(filepath.Join(filepath.Dir(p), "config"), []byte("untrusted"), 0600)
				case "unsafe-runtime":
					return os.WriteFile(filepath.Join(p, "dev/device"), []byte("not portable"), 0600)
				case "canceled":
					cancel()
				}
				return nil
			})
			if err == nil || !absent(c.prep(op.RootfsSHA256)) || len(h.calls) > 0 {
				t.Fatal("invalid root was published")
			}
		})
	}
}

func TestPreparedSourceIsSingleUseAndBoundToExactTree(t *testing.T) {
	c, h, op := prepared(t)
	ctx := t.Context()
	s, err := c.Snapshot(ctx, op)
	must(t, err)
	if err = c.WithPreparedMapping(ctx, op.RootfsSHA256, shifted.UIDBase, shifted.GIDBase, func(string) error { t.Fatal("duplicate digest callback"); return nil }); err == nil {
		t.Fatal("replaced prepared source")
	}
	if err = c.WithPreparedMapping(ctx, "../../bad", shifted.UIDBase, shifted.GIDBase, guest); !errors.Is(err, ErrInvalid) {
		t.Fatal("digest allowed a path")
	}
	path := filepath.Join(c.prep(op.RootfsSHA256), "rootfs", "sbin", "procd")
	data, err := os.ReadFile(path)
	must(t, err)
	data[0] ^= 1
	must(t, os.WriteFile(path, data, 0755))
	if _, err = c.CompareAndRun(ctx, op, s); !errors.Is(err, ErrChanged) || len(h.calls) != 0 {
		t.Fatal("edited disk accepted")
	}
}
func TestRecordConfigAndLiveIdentity(t *testing.T) {
	for _, test := range []string{"missing", "bad-mode", "truncated", "duplicated", "same-config-new-inode", "changed-config", "new-root", "swapped-record", "bad-counter", "unexpected-running", "unavailable", "unknown-output", "mount", "group-readable", "pending-torn", "unstable-pid", "identity-drift", "invalid-guest"} {
		t.Run(test, func(t *testing.T) {
			c, h, op := created(t)
			if test == "unstable-pid" || test == "identity-drift" || test == "invalid-guest" {
				run(t, c, op)
			}
			n := len(h.writes())
			meta := c.meta(op.ID, ".json")
			conf := filepath.Join(c.dir(op.ID), "config")
			guest := filepath.Join(c.guestDir(shifted), op.ID)
			switch test {
			case "missing":
				must(t, os.Remove(meta))
			case "bad-mode":
				must(t, os.Chmod(meta, 0644))
			case "truncated":
				must(t, os.Truncate(meta, 12))
			case "duplicated":
				data, err := os.ReadFile(meta)
				must(t, err)
				must(t, os.WriteFile(meta, append([]byte(`{"ID":"ignored",`), data[1:]...), 0600))
			case "same-config-new-inode":
				data, err := os.ReadFile(conf)
				must(t, err)
				must(t, writeAtomic(conf, data, true))
			case "changed-config":
				must(t, os.WriteFile(conf, []byte("unexpected config\n"), 0600))
			case "new-root":
				must(t, os.Rename(guest, guest+".old"))
				must(t, os.Mkdir(guest, 0700))
			case "swapped-record", "bad-counter":
				var r record
				must(t, c.readJSON(meta, &r))
				if test == "swapped-record" {
					r.ID = NewID()
				} else {
					r.Revision = 3
				}
				must(t, writeJSON(meta, r, true))
			case "unexpected-running":
				h.running = true
				h.token[0] = 1
			case "unavailable":
				h.unready = true
			case "unknown-output":
				h.malformed = "info"
			case "mount":
				h.fsMounted = true
			case "group-readable":
				must(t, os.Chmod(filepath.Join(c.root, "records"), 0750))
			case "pending-torn":
				must(t, os.WriteFile(c.meta(op.ID, ".pending"), nil, 0600))
			case "unstable-pid":
				h.changeProcess = true
			case "identity-drift":
				h.token[0]++
			case "invalid-guest":
				h.badProcess = true
			}
			if got, err := c.Inspect(t.Context(), op.ID); err == nil || got != (Evidence{}) || len(h.writes()) != n {
				t.Fatal("trusted unverifiable guest")
			}
		})
	}
}

func TestReadbackAfterCommitMustStillAgree(t *testing.T) {
	c, h, op := prepared(t)
	s, err := c.Snapshot(t.Context(), op)
	must(t, err)
	h.after = func(action string) {
		if action == "info" && h.reads == 3 {
			h.malformed = "info"
		}
	}
	if got, err := c.CompareAndRun(t.Context(), op, s); !errors.Is(err, ErrPending) || got != (Status{}) {
		t.Fatal("post-commit uncertainty treated as success")
	}
	if absent(c.meta(op.ID, ".json")) || absent(c.meta(op.ID, ".pending")) {
		t.Fatal("lost evidence needed for reconciliation")
	}
}
func TestExactSubordinateRanges(t *testing.T) {
	for _, v := range []string{"root:65536:65536\n", "0:65536:65536\nuser:131072:65536\n"} {
		if !assigned(v, 65536) {
			t.Fatal("dedicated mapping rejected")
		}
	}
	for _, v := range []string{"", "other:65536:65536", "root:65536:65535", "root:65536:65537", "root:65537:65536", "root:65536:65536\nuser:131071:1", "root:65536:65536\nroot:65536:65536", "root:65536:65536\nuser:4294967295:2", "root:65536:65536\nbad"} {
		if assigned(v, 65536) {
			t.Fatal("overlap or invalid mapping accepted")
		}
	}
	if !accountsClear("root:x:0:0:root:/root:/bin/sh\n", 65536, 2) || accountsClear("other:x:65537:0:other:/tmp:/usr/bin/false", 65536, 2) || accountsClear("other:x:7:65537:other:/tmp:/usr/bin/false", 65536, 3) {
		t.Fatal("local account overlap")
	}
	if !overlap(65536, 131071) || overlap(65536, 131072) {
		t.Fatal("incorrect range adjacency")
	}
	c, h, op := created(t)
	if c.available(t.Context(), shifted, allocation{}) == nil || len(h.writes()) != 1 || c.available(t.Context(), Mapping{196608, 327680}, allocation{}) != nil {
		t.Fatal("mapping reuse not excluded")
	}
	var saved record
	must(t, c.readJSON(c.meta(op.ID, ".json"), &saved))
	if !saved.Source.valid() || !saved.Source.Mapping.valid() {
		t.Fatal("missing verified source")
	}
}
func TestStatusParsersFailClosed(t *testing.T) {
	for _, text := range []string{"", "STOPPED", "State: STOPPED\nPID: 99\n", "State: STOPPING\n", "State: RUNNING\n", "State: RUNNING\nPID: 1\n", "State: RUNNING\nPID: 01\n", "State: RUNNING\nPID: -1\n", "State: RUNNING\nPID: 55\nother", "State: RUNNING\nPID: 4194305\n"} {
		if _, err := parseInfo([]byte(text)); err == nil {
			t.Fatal("accepted ambiguous provider output", text)
		}
	}
	status := "NSpid:\t321 1\nNoNewPrivs:\t1\n"
	if !securedInit(status, 321) || securedInit(status, 322) || securedInit(strings.Replace(status, "Privs:\t1", "Privs:\t0", 1), 321) {
		t.Fatal("unverified init")
	}
	mapping := " 0      65536    65536\n"
	if !exactMap(mapping, 65536) || exactMap(mapping, 0) || exactMap(mapping+"1 2 3\n", 65536) {
		t.Fatal("bad namespace map")
	}
	net := "Inter-|Receive|Transmit\n face |bytes|bytes\n   lo:" + strings.Repeat(" 0", 16) + "\n"
	if !onlyLoopback(net) || onlyLoopback(net+"eth0: "+strings.Repeat(" 1", 16)+"\n") || onlyLoopback(strings.Replace(net, "lo:", "veth:", 1)) {
		t.Fatal("bad isolated interface list")
	}
	proc := "321 (init process) S " + strings.Repeat("0 ", 18) + "8523 9 0"
	if processStart(proc, 321) != "8523" || processStart(proc, 322) != "" || processStart("321 (init) Z ", 321) != "" {
		t.Fatal("unverified process start tick")
	}
	var output output
	n, err := io.Copy(&output, bytes.NewReader(bytes.Repeat([]byte{'x'}, 12345)))
	must(t, err)
	if n != 12345 || !output.overflow || output.data.Len() > 4096 {
		t.Fatal("unbounded process output")
	}
}
func TestMountEvidence(t *testing.T) {
	const root = "/storage/a b"
	ordinary := "1 0 8:1 / / rw - ext4 /dev/fixture rw\n"
	if !clearOfMounts(ordinary, root) {
		t.Fatal("ordinary root rejected")
	}
	for _, text := range []string{"", "unknown\n", ordinary + "2 1 8:1 / /storage/a\\040b rw - ext4 /dev/fixture rw\n", ordinary + "2 1 8:1 /x /storage/a\\040b/etc rw - ext4 /dev/fixture rw\n", ordinary + "2 1 8:1 /storage/a\\040b/etc /var/other rw - ext4 /dev/fixture rw\n"} {
		if clearOfMounts(text, root) {
			t.Fatal("unverified mount allowed", text)
		}
	}
}
func TestOperatorDeadlineAndLateCancellation(t *testing.T) {
	c, h, op := prepared(t)
	ctx := t.Context()
	s, err := c.Snapshot(ctx, op)
	must(t, err)
	for _, limit := range []time.Time{{}, time.Now().Add(-time.Second), time.Now().Add(70 * time.Second)} {
		if _, err = c.CompareAndRunBefore(ctx, op, s, limit); !errors.Is(err, ErrChanged) {
			t.Fatal("invalid admission deadline")
		}
	}
	if len(h.calls) > 0 || !absent(c.meta(op.ID, ".pending")) {
		t.Fatal("expired action admitted")
	}
	run(t, c, op)
	start := Request{Action: "start", ID: op.ID}
	s, err = c.Snapshot(ctx, start)
	must(t, err)
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	reads := h.reads
	h.after = func(a string) {
		if a == "info" && h.reads == reads+3 {
			cancel()
		}
	}
	if _, err = c.CompareAndRunBefore(canceled, start, s, time.Now().Add(40*time.Second)); !errors.Is(err, ErrPending) || len(h.writes()) != 1 {
		t.Fatal("canceled after barrier still issued start")
	}
}

func TestUnifiedCgroupBoundedReadback(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "guest")
	must(t, os.Mkdir(path, 0700))
	for name, data := range map[string]string{"cpu.max": "100000 100000\n", "memory.max": "536870912\n", "pids.max": "256\n"} {
		must(t, os.WriteFile(filepath.Join(path, name), []byte(data), 0600))
	}
	if !boundedGroup("0::/guest\n", root) {
		t.Fatal("valid cgroup rejected")
	}
	for _, bad := range []string{"", "0::/", "0::/guest/../guest", "1:cpu:/guest", "0::/guest\n2:cpu:/guest", "0::/unknown", "0::guest"} {
		if boundedGroup(bad, root) {
			t.Fatal("malformed cgroup accepted", bad)
		}
	}
	must(t, os.WriteFile(filepath.Join(path, "memory.max"), []byte("max\n"), 0600))
	if boundedGroup("0::/guest\n", root) {
		t.Fatal("unbounded memory accepted")
	}
}

func TestPreflightBeforeExtractingIntoMappedGuest(t *testing.T) {
	c, h, op := fixture(t)
	run := func(m Mapping, cb func(string) error) error {
		return c.WithPreparedMapping(t.Context(), op.RootfsSHA256, m.UIDBase, m.GIDBase, cb)
	}
	forbidden := func(string) error { t.Fatal("import callback ran before allocation check"); return nil }
	if err := run(Mapping{0, 0}, forbidden); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid mapping accepted")
	}
	if err := run(Mapping{65536, 65536}, forbidden); !errors.Is(err, ErrOwnership) {
		t.Fatal("undelegated mapping accepted")
	}
	h.unready = true
	if err := run(shifted, forbidden); !errors.Is(err, ErrOwnership) {
		t.Fatal("unverified preflight accepted")
	}
	h.unready = false
	p := c.guestDir(shifted)
	if err := run(shifted, func(root string) error {
		must(t, guest(root))
		must(t, os.Rename(p, p+".old"))
		must(t, os.Mkdir(p, 0700))
		must(t, os.Chmod(p, 0710))
		return nil
	}); !errors.Is(err, ErrChanged) {
		t.Fatal("replaced receiver parent committed", err)
	}
	if !absent(c.prep(op.RootfsSHA256)) {
		t.Fatal("published unstable receiver")
	}
	must(t, run(shifted, guest))
	if _, err := c.Snapshot(t.Context(), op); err != nil {
		t.Fatal("preflighted source not resumable", err)
	}
}
