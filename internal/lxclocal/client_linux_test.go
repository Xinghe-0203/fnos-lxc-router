package lxclocal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var shifted = Mapping{131072, 262144}

// Fake only the OS/operator trust checks, observed process and LXC subprocess.
// Paths, .lock, private files, expanded-tree seal, pending intent and the full
// commit/readback logic all use this test's ordinary unprivileged temp files.
type fakeHost struct {
	t                                        *testing.T
	client                                   *Client
	running                                  bool
	token                                    [32]byte
	fsMounted, unready, badOwner, badProcess bool
	changeProcess                            bool
	preflight                                func()
	after                                    func(string)
	fail, malformed                          string
	calls                                    []invocation
	reads                                    int
}

func (f *fakeHost) trusted(root string) error {
	if root != f.client.root || root == base {
		f.t.Fatal("not an isolated test root")
	}
	return nil
}
func (f *fakeHost) unmounted(string) error {
	if f.fsMounted {
		return ErrOwnership
	}
	return nil
}
func (f *fakeHost) guestOwner(fi os.FileInfo) Mapping {
	if f.badOwner && fi.Name() == "procd" {
		return Mapping{}
	}
	return shifted
}
func (f *fakeHost) ready(ctx context.Context, action string, m Mapping) error {
	if f.preflight != nil {
		f.preflight()
	}
	if f.unready || m != shifted {
		return ErrUnavailable
	}
	return ctx.Err()
}
func (f *fakeHost) gone(pid int) bool { return pid == 321 && !f.running && f.malformed != "lingering" }
func (f *fakeHost) process(ctx context.Context, pid int, r record) ([32]byte, error) {
	if f.badProcess || pid != 321 || !f.running {
		return [32]byte{}, ErrOwnership
	}
	if f.changeProcess {
		f.token[0]++
	}
	return f.token, ctx.Err()
}
func (f *fakeHost) run(ctx context.Context, cmd invocation) ([]byte, error) {
	f.t.Helper()
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
		f.t.Fatal("missing command deadline or canceled dispatch")
	}
	args := cmd.arguments
	if len(args) < 5 || args[0] != "-P" || args[1] != filepath.Join(f.client.root, "instances") || args[2] != "-n" || !validHex(args[3], 32) {
		f.t.Fatalf("unexpected args %+v", args)
	}
	id := args[3]
	action := strings.TrimPrefix(cmd.executable, "/usr/bin/lxc-")
	if action != "info" {
		var pending struct {
			Request Request
			Prior   record
		}
		if f.client.readJSON(f.client.meta(id, ".pending"), &pending) != nil || pending.Request.Action != action ||
			pending.Request.ID != id || pending.Prior.ID != id {
			f.t.Fatal("mutation attempted before a complete pending record")
		}
	}
	f.calls = append(f.calls, cmd)
	if f.fail == action {
		return nil, errors.New("private host diagnostics")
	}
	switch action {
	case "info":
		if !reflect.DeepEqual(args[4:], []string{"-s", "-p"}) {
			f.t.Fatal(args)
		}
		f.reads++
		if f.after != nil {
			f.after(action)
		}
		if f.malformed == "info" {
			return []byte("State: STOPPING\n"), nil
		}
		if f.running {
			return []byte("State:          RUNNING\nPID:            321\n"), nil
		}
		return []byte("State:          STOPPED\n"), nil
	case "create":
		if len(args) != 8 || args[4] != "-f" || args[6] != "-t" || args[7] != "none" || !strings.HasPrefix(args[5], filepath.Join(f.client.root, "prepared")+"/") {
			f.t.Fatal(args)
		}
		initial, err := os.ReadFile(args[5])
		must(f.t, err)
		if string(initial) != seedConfig || strings.Contains(string(initial), "rootfs") {
			f.t.Fatal("unsafe seed")
		}
		dir := f.client.dir(id)
		// Upstream liblxc 6.0.6 uses a temporary umask of 0002 and
		// mkdir(0770), accepting an existing directory without chmod.
		if e := os.Mkdir(dir, 0770); e == nil {
			must(f.t, os.Chmod(dir, 0770))
		} else if !os.IsExist(e) {
			f.t.Fatal(e)
		}
		if f.malformed == "seed" {
			initial = append(initial, '#')
		}
		must(f.t, os.WriteFile(filepath.Join(dir, "config"), initial, 0600))
	case "start":
		if !reflect.DeepEqual(args[4:], []string{"-d"}) {
			f.t.Fatal(args)
		}
		if f.malformed != "start" {
			f.running = true
			f.token[0]++
		}
	case "stop":
		if !reflect.DeepEqual(args[4:], []string{"--nokill", "-t", "30"}) {
			f.t.Fatal(args)
		}
		if f.malformed != "stop" {
			f.running = false
		}
	default:
		f.t.Fatal("unexpected executable", cmd.executable)
	}
	if f.after != nil {
		f.after(action)
	}
	if f.malformed == "output" {
		return []byte("ambiguous"), nil
	}
	return nil, nil
}
func (f *fakeHost) writes() []string {
	var out []string
	for _, call := range f.calls {
		a := strings.TrimPrefix(call.executable, "/usr/bin/lxc-")
		if a != "info" {
			out = append(out, a)
		}
	}
	return out
}
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func digest(s string) string { sum := sha256.Sum256([]byte(s)); return hex.EncodeToString(sum[:]) }
func guest(root string) error {
	for _, d := range []string{"etc", "sbin", "bin", "tmp", "proc", "sys", "dev"} {
		if err := os.Mkdir(filepath.Join(root, d), 0755); err != nil {
			return err
		}
	}
	for _, name := range []string{"sbin/procd", "bin/busybox", "etc/openwrt_release"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("test-only "+name), 0755); err != nil {
			return err
		}
	}
	if err := os.Symlink("procd", filepath.Join(root, "sbin/init")); err != nil {
		return err
	}
	return os.Symlink("/bin/busybox", filepath.Join(root, "bin/sh"))
}
func fixture(t *testing.T) (*Client, *fakeHost, Request) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "store")
	must(t, os.Mkdir(root, 0700))
	must(t, os.Chmod(root, 0700))
	for _, d := range []string{"instances", "prepared", "records", "reviews"} {
		must(t, os.Mkdir(filepath.Join(root, d), 0700))
	}
	must(t, os.WriteFile(filepath.Join(root, ".lock"), nil, 0600))
	h := &fakeHost{t: t}
	c := &Client{root: root, owner: uint32(os.Geteuid()), host: h}
	h.client = c
	must(t, os.Mkdir(c.guestDir(shifted), 0700))
	must(t, os.Chmod(c.guestDir(shifted), 0710))
	return c, h, Request{Action: "create", ID: NewID(), RootfsSHA256: digest("verified-local-image"), Mapping: shifted}
}
func prepared(t *testing.T) (*Client, *fakeHost, Request) {
	t.Helper()
	c, h, op := fixture(t)
	must(t, c.WithPreparedMapping(t.Context(), op.RootfsSHA256, shifted.UIDBase, shifted.GIDBase, guest))
	return c, h, op
}
func run(t *testing.T, c *Client, op Request) Status {
	t.Helper()
	s, err := c.Snapshot(t.Context(), op)
	must(t, err)
	if s.Identity == [32]byte{} || s.Revision == 0 || s.binding == [32]byte{} {
		t.Fatal("empty snapshot")
	}
	got, err := c.CompareAndRun(t.Context(), op, s)
	must(t, err)
	expected := s.Revision
	if op.Action != "status" {
		expected++
	}
	if got.Identity != s.Identity || got.Revision != expected || got.ID != op.ID {
		t.Fatal("incorrect committed identity/revision")
	}
	return got
}
func created(t *testing.T) (*Client, *fakeHost, Request) {
	t.Helper()
	c, h, op := prepared(t)
	run(t, c, op)
	return c, h, Request{Action: "start", ID: op.ID}
}

func TestInspectDoesNotTrustReusedPIDOrSerializeInitGeneration(t *testing.T) {
	c, h, op := created(t)
	run(t, c, op)
	e, err := c.Inspect(t.Context(), op.ID)
	must(t, err)
	if e.PID != 321 || e.InitGeneration == [32]byte{} {
		t.Fatal("missing running evidence")
	}
	b, err := json.Marshal(e)
	must(t, err)
	if strings.Contains(string(b), "InitGeneration") {
		t.Fatal("serialized private init generation")
	}
	n := len(h.writes())
	h.token[0]++ // The two new observations agree on PID 321, but not on the saved generation.
	if stale, err := c.Inspect(t.Context(), op.ID); !errors.Is(err, ErrChanged) || stale != (Evidence{}) || len(h.writes()) != n {
		t.Fatal("accepted a different init behind the same PID")
	}
}

func TestNativeLifecycleAndIndependentReopen(t *testing.T) {
	c, h, op := prepared(t)
	ctx := t.Context()
	s, err := c.Snapshot(ctx, op)
	must(t, err)
	if s.State != "create-checked" || s.Revision != 1 {
		t.Fatal("missing reservation")
	}
	for i, step := range []struct {
		action, want string
		rev          uint64
		pid          int
	}{
		{"create", "stopped", 2, 0}, {"status", "stopped", 2, 0}, {"start", "running", 3, 321},
		{"status", "running", 3, 321}, {"stop", "stopped", 4, 0}, {"start", "running", 5, 321}, {"stop", "stopped", 6, 0},
	} {
		req := Request{Action: step.action, ID: op.ID}
		if i == 0 {
			req = op
		}
		got := run(t, c, req)
		if got.State != step.want || got.Revision != step.rev || got.Identity != s.Identity {
			t.Fatalf("mismatch %s", step.action)
		}
		// No cached state is trusted after restart.
		fresh := *c
		before := h.reads
		e, err := fresh.Inspect(ctx, op.ID)
		must(t, err)
		if h.reads-before != 2 || e.Status != got || e.RootfsSHA256 != op.RootfsSHA256 || !e.NoNIC || e.PID != step.pid || e.Mapping != shifted {
			t.Fatalf("bad evidence after %s", step.action)
		}
		wantGeneration := [32]byte{}
		if e.State == "running" {
			wantGeneration = h.token
		}
		if e.InitGeneration != wantGeneration {
			t.Fatalf("wrong confirmed init generation after %s", step.action)
		}
		if !absent(c.meta(op.ID, ".pending")) {
			t.Fatal("settled mutation still pending")
		}
	}
	if !reflect.DeepEqual(h.writes(), []string{"create", "start", "stop", "start", "stop"}) {
		t.Fatal(h.writes())
	}
	if !absent(filepath.Join(c.prep(op.RootfsSHA256), "rootfs")) {
		t.Fatal("source tree was reused or copied")
	}
	data, err := os.ReadFile(filepath.Join(c.dir(op.ID), "config"))
	must(t, err)
	for _, line := range []string{"lxc.net.0.type = empty", "lxc.start.auto = 0", "lxc.idmap = u 0 131072 65536", "lxc.idmap = g 0 262144 65536", "lxc.no_new_privs = 1", "lxc.signal.halt = SIGPWR", "lxc.apparmor.profile = generated", "lxc.rootfs.path = dir:" + filepath.Join(c.guestDir(shifted), op.ID)} {
		if !strings.Contains(string(data), line+"\n") {
			t.Fatal("missing config property", line)
		}
	}
	for _, bad := range []string{"lxc.include", "lxc.hook", "lxc.mount.entry", "unconfined", "lxc.net.1.", "lxc.net.0.link", "lxc.net.0.type = none"} {
		if strings.Contains(string(data), bad) {
			t.Fatal("unexpected privilege or network option", bad)
		}
	}
}
func TestSnapshotEditsAndABA(t *testing.T) {
	c, h, op := prepared(t)
	ctx := t.Context()
	s, err := c.Snapshot(ctx, op)
	must(t, err)
	for _, edit := range []func(*Snapshot){
		func(s *Snapshot) { s.Identity[0]++ }, func(s *Snapshot) { s.Revision++ },
		func(s *Snapshot) { s.State = "running" }, func(s *Snapshot) { s.binding = [32]byte{} },
	} {
		bad := s
		edit(&bad)
		if got, err := c.CompareAndRun(ctx, op, bad); !errors.Is(err, ErrChanged) || got != (Status{}) {
			t.Fatal("accepted edited snapshot")
		}
	}
	altered := op
	altered.ID = NewID()
	if _, err = c.CompareAndRun(ctx, altered, s); !errors.Is(err, ErrChanged) {
		t.Fatal("snapshot substitution")
	}
	if len(h.writes()) != 0 {
		t.Fatal("writes before valid consent")
	}
	run(t, c, op)
	if _, err = c.CompareAndRun(ctx, op, s); err == nil {
		t.Fatal("replayed creation")
	}
	start := Request{Action: "start", ID: op.ID}
	stale, err := c.Snapshot(ctx, start)
	must(t, err)
	run(t, c, start)
	run(t, c, Request{Action: "stop", ID: op.ID})
	if _, err = c.CompareAndRun(ctx, start, stale); !errors.Is(err, ErrChanged) {
		t.Fatal("accepted prior stopped revision")
	}
	if !reflect.DeepEqual(h.writes(), []string{"create", "start", "stop"}) {
		t.Fatal(h.writes())
	}
	renewed, err := c.Snapshot(ctx, start)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(c.guestDir(shifted), op.ID, "etc/openwrt_release"), []byte("changed after approval"), 0644))
	if _, err = c.CompareAndRun(ctx, start, renewed); !errors.Is(err, ErrChanged) {
		t.Fatal("review did not bind mutable disk")
	}
	if !absent(c.meta(op.ID, ".pending")) {
		t.Fatal("read-only mismatch created pending intent")
	}
}
func TestPendingDistinguishesAmbiguousProvider(t *testing.T) {
	for _, tc := range []struct{ a, fail, bad string }{
		{"create", "create", ""}, {"create", "", "seed"}, {"create", "", "output"}, {"create", "info", ""},
		{"start", "start", ""}, {"start", "", "start"}, {"start", "", "output"}, {"stop", "stop", ""}, {"stop", "", "stop"}, {"stop", "", "lingering"},
	} {
		t.Run(tc.a+"-"+tc.fail+"-"+tc.bad, func(t *testing.T) {
			c, h, op := prepared(t)
			if tc.a != "create" {
				run(t, c, op)
				op = Request{Action: "start", ID: op.ID}
			}
			if tc.a == "stop" {
				run(t, c, op)
				op.Action = "stop"
			}
			s, err := c.Snapshot(t.Context(), op)
			must(t, err)
			h.fail = tc.fail
			h.malformed = tc.bad
			got, err := c.CompareAndRun(t.Context(), op, s)
			if !errors.Is(err, ErrPending) || got != (Status{}) || strings.Contains(err.Error(), "private") {
				t.Fatalf("ambiguous completion: %v", err)
			}
			writes := len(h.writes())
			h.fail = ""
			h.malformed = ""
			fresh := *c
			if e, err := fresh.Inspect(t.Context(), op.ID); !errors.Is(err, ErrPending) || e != (Evidence{}) {
				t.Fatal("pending was published as successful")
			}
			if _, err = fresh.CompareAndRun(t.Context(), op, s); !errors.Is(err, ErrPending) || len(h.writes()) != writes {
				t.Fatal("pending mutation replayed")
			}
		})
	}
}
func TestCancelBeforeAndAfterBoundary(t *testing.T) {
	c, h, op := prepared(t)
	s, err := c.Snapshot(t.Context(), op)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	h.preflight = cancel
	if _, err = c.CompareAndRun(ctx, op, s); !errors.Is(err, context.Canceled) || len(h.writes()) != 0 || !absent(c.meta(op.ID, ".pending")) {
		t.Fatal("canceled preflight dispatched")
	}
	h.preflight = nil
	run(t, c, op)
	start := Request{Action: "start", ID: op.ID}
	s, err = c.Snapshot(t.Context(), start)
	must(t, err)
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	h.after = func(action string) {
		if action == "start" {
			cancel()
		}
	}
	got, err := c.CompareAndRun(ctx, start, s)
	if got != (Status{}) || !errors.Is(err, ErrPending) || !h.running {
		t.Fatal("post-dispatch cancellation reported success")
	}
}
func TestFlockAndReadLease(t *testing.T) {
	c, h, op := created(t)
	ctx := t.Context()
	before, err := c.Snapshot(ctx, op)
	must(t, err)
	other := *c
	err = c.WithStoppedIdentity(ctx, op.ID, func(root string, identity [32]byte, revision uint64) error {
		if root != filepath.Join(c.guestDir(shifted), op.ID) || identity != before.Identity || revision != before.Revision {
			t.Fatal("lease mismatch")
		}
		if _, e := other.CompareAndRun(ctx, op, before); !errors.Is(e, ErrBusy) {
			t.Fatalf("cross-client mutation during export: %v", e)
		}
		return nil
	})
	must(t, err)
	if len(h.writes()) != 1 {
		t.Fatal("lock did not exclude other client")
	}
	run(t, c, op)
	err = c.WithStoppedRoot(ctx, op.ID, func(string) error { t.Fatal("running root leased"); return nil })
	if !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	run(t, c, Request{Action: "stop", ID: op.ID})
	err = c.WithStoppedRoot(ctx, op.ID, func(p string) error { return os.WriteFile(filepath.Join(p, "etc/change"), []byte("mutation"), 0600) })
	if !errors.Is(err, ErrChanged) {
		t.Fatal("changed export root accepted")
	}
}
func TestInvalidRequestAndDisabledClient(t *testing.T) {
	c, h, op := fixture(t)
	for i, req := range []Request{
		{}, {Action: "restart", ID: op.ID}, {Action: "status", ID: strings.Repeat("0", 32)},
		{Action: "stop", ID: "../../fake"}, {Action: "start", ID: strings.Repeat("A", 32)},
		{Action: "status", ID: op.ID, Mapping: shifted}, {Action: "stop", ID: op.ID, RootfsSHA256: op.RootfsSHA256},
		{Action: "create", ID: op.ID, RootfsSHA256: op.RootfsSHA256, Mapping: Mapping{65535, 65536}},
		{Action: "create", ID: op.ID, RootfsSHA256: op.RootfsSHA256, Mapping: Mapping{65536, math.MaxUint32 - 65535}},
		{Action: "create", ID: op.ID, RootfsSHA256: strings.Repeat("0", 64), Mapping: shifted},
	} {
		if _, err := c.Snapshot(t.Context(), req); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid %d accepted: %v", i, err)
		}
	}
	if _, err := new(Client).Snapshot(t.Context(), op); !errors.Is(err, ErrUnavailable) {
		t.Fatal("zero Client enabled")
	}
	if _, err := (*Client)(nil).Inspect(t.Context(), op.ID); !errors.Is(err, ErrUnavailable) {
		t.Fatal("nil Client enabled")
	}
	if New().root != base || len(h.calls) > 0 {
		t.Fatal("constructor or invalid action dispatched")
	}
	if !(Mapping{65536, math.MaxUint32 - 65536}).valid() {
		t.Fatal("safe range rejected")
	}
}

// Use temporary ordinary files only. A failed registration leaves the exact
// pending marker, payload and original definition for manual reconciliation.
func TestPrivateDefinitionReservation(t *testing.T) {
	for _, test := range []string{"success", "mode", "replacement", "symlink", "hardlink", "config-mode", "extra", "parent-link"} {
		t.Run(test, func(t *testing.T) {
			c, h, op := prepared(t)
			ctx := t.Context()
			dir := c.dir(op.ID)
			path := filepath.Join(dir, "config")
			saved := filepath.Join(c.root, "saved")
			root := filepath.Join(c.prep(op.RootfsSHA256), "rootfs")
			disk, err := os.Lstat(root)
			must(t, err)
			var original os.FileInfo
			h.after = func(action string) {
				if action != "create" {
					return
				}
				original, err = os.Lstat(dir)
				must(t, err)
				if original.Mode() != os.ModeDir|0700 {
					t.Fatal("liblxc had to create a group-writable directory")
				}
				switch test {
				case "mode":
					must(t, os.Chmod(dir, 0770))
				case "replacement":
					must(t, os.Rename(dir, saved))
					must(t, os.Mkdir(dir, 0700))
					must(t, os.WriteFile(path, []byte(seedConfig), 0600))
				case "symlink":
					must(t, os.Rename(path, saved))
					must(t, os.Symlink(saved, path))
				case "hardlink":
					must(t, os.Link(path, saved))
				case "config-mode":
					must(t, os.Chmod(path, 0660))
				case "extra":
					must(t, os.WriteFile(filepath.Join(dir, "partial"), nil, 0600))
				case "parent-link":
					must(t, os.Rename(dir, saved))
					must(t, os.Symlink(saved, dir))
				}
			}
			s, err := c.Snapshot(ctx, op)
			must(t, err)
			got, err := c.CompareAndRun(ctx, op, s)
			if original == nil || len(h.writes()) != 1 || h.writes()[0] != "create" {
				t.Fatal("wrong provider calls")
			}
			if test == "success" {
				must(t, err)
				st, err := os.Lstat(dir)
				must(t, err)
				if !os.SameFile(original, st) || st.Mode() != os.ModeDir|0700 || got.State != "stopped" {
					t.Fatal("unexpected final definition")
				}
				return
			}
			if !errors.Is(err, ErrPending) || got != (Status{}) || absent(c.meta(op.ID, ".pending")) || !absent(c.meta(op.ID, ".json")) {
				t.Fatal("accepted or forgot an ambiguous registration")
			}
			st, err := os.Lstat(root)
			must(t, err)
			if !os.SameFile(disk, st) || !absent(filepath.Join(c.guestDir(op.Mapping), op.ID)) {
				t.Fatal("moved disk before verifying definition")
			}
			before := diskInventory(t, c)
			if _, e := c.CompareAndRun(ctx, op, s); !errors.Is(e, ErrPending) || len(h.writes()) != 1 || diskInventory(t, c) != before {
				t.Fatal("replayed or changed an uncertain registration")
			}
		})
	}
}
