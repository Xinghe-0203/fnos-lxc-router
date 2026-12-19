package lxclocal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// No lifecycle operation constructs these fixtures. Even a fake invocation of
// a mutation is a test failure, and the complete file inventory must not change.
type diagnosticHost struct{ *fakeHost }

func (h diagnosticHost) run(ctx context.Context, cmd invocation) ([]byte, error) {
	if cmd.executable != "/usr/bin/lxc-info" {
		h.t.Fatal("diagnostic attempted a mutation")
	}
	if _, err := h.client.Inspect(ctx, cmd.arguments[3]); !errors.Is(err, ErrBusy) {
		h.t.Fatal("probe occurred outside exclusive diagnostic lease")
	}
	return h.fakeHost.run(ctx, cmd)
}

type unresolved struct {
	c   *Client
	h   *fakeHost
	p   pendingIntent
	cur record
}

func pendingFixture(t *testing.T, action, phase string) unresolved {
	t.Helper()
	c, h, op := fixture(t)
	c.host = diagnosticHost{h}
	prep := c.prep(op.RootfsSHA256)
	must(t, os.Mkdir(prep, 0700))
	root := filepath.Join(c.guestDir(shifted), op.ID)
	if phase == "uncommitted" {
		root = filepath.Join(prep, "rootfs")
	}
	must(t, os.Mkdir(root, 0700))
	must(t, guest(root))
	disk := func(path string) inode {
		st, err := os.Lstat(path)
		must(t, err)
		return node(st)
	}
	tree, err := c.tree(t.Context(), root, shifted, nil)
	must(t, err)
	original := seal{1, NewID(), op.RootfsSHA256, shifted, disk(root), disk(c.guestDir(shifted)), tree}
	must(t, writeJSON(filepath.Join(prep, "seal.json"), original, false))
	stored := record{ID: op.ID, Source: original, Revision: 2}
	if phase != "uncommitted" {
		dir := c.dir(op.ID)
		must(t, os.Mkdir(dir, 0700))
		cfg := filepath.Join(dir, "config")
		must(t, os.WriteFile(cfg, c.config(stored), 0600))
		stored.Directory, stored.Config = disk(dir), disk(cfg)
	}
	prior := stored
	switch action {
	case "create":
		prior.Revision = 1
		prior.Config, prior.Directory = inode{}, inode{}
	case "start":
		op = Request{Action: "start", ID: op.ID}
		if phase == "advanced" {
			stored.Revision++
			stored.Running = hash("recorded start")
		}
	case "stop":
		op = Request{Action: "stop", ID: op.ID}
		prior.Revision = 3
		prior.Running = hash("recorded init")
		if phase == "advanced" {
			stored.Revision = 4
		} else {
			stored = prior
		}
	default:
		t.Fatal("invalid diagnostic fixture action")
	}
	if phase != "uncommitted" {
		must(t, writeJSON(c.meta(op.ID, ".json"), stored, false))
	}
	intent := pendingIntent{op, prior}
	must(t, writeJSON(c.meta(op.ID, ".pending"), intent, false))
	h.running = stored.Running != [32]byte{}
	h.token = stored.Running
	return unresolved{c, h, intent, stored}
}

func diskInventory(t *testing.T, c *Client) string {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(filepath.Dir(c.root), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		st, err := d.Info()
		if err != nil {
			return err
		}
		x := st.Sys().(*syscall.Stat_t)
		fmt.Fprintf(h, "%s:%v:%v:%o:%d:%d:%d:%v:%v\n", path, node(st), st.Size(), x.Mode, x.Uid, x.Gid, x.Nlink, x.Mtim, x.Ctim)
		switch {
		case st.Mode().IsRegular():
			b, e := os.ReadFile(path)
			if e != nil {
				return e
			}
			h.Write(b)
		case st.Mode()&os.ModeSymlink != 0:
			dest, e := os.Readlink(path)
			if e != nil {
				return e
			}
			h.Write([]byte(dest))
		}
		return nil
	})
	must(t, err)
	return hex.EncodeToString(h.Sum(nil))
}

func (u unresolved) diagnose(t *testing.T, ctx context.Context) (PendingReport, error) {
	t.Helper()
	before := diskInventory(t, u.c)
	r, err := u.c.DiagnosePending(ctx, u.p.Prior.ID)
	if diskInventory(t, u.c) != before || len(u.h.writes()) != 0 || absent(u.c.meta(u.p.Prior.ID, ".pending")) {
		t.Fatal("diagnostic altered the fixture, lock or pending marker")
	}
	return r, err
}

func TestPendingReadOnlyLifecyclePhases(t *testing.T) {
	for _, tc := range []struct {
		action, phase, observed string
		prior                   uint64
		reads                   int
	}{
		{"create", "uncommitted", "unknown", 1, 0}, {"create", "advanced", "stopped", 1, 2},
		{"start", "prior", "stopped", 2, 2}, {"start", "advanced", "running", 2, 2},
		{"stop", "prior", "running", 3, 2}, {"stop", "advanced", "stopped", 3, 2},
	} {
		t.Run(tc.action+"-"+tc.phase, func(t *testing.T) {
			u := pendingFixture(t, tc.action, tc.phase)
			r, err := u.diagnose(t, t.Context())
			must(t, err)
			v := r.data
			if !v.Blocked || v.RetryAllowed || v.Settled || v.Action != tc.action || v.Journal != tc.phase ||
				v.Observation != tc.observed || v.PriorRevision != tc.prior || u.h.reads != tc.reads || len(v.IdentityHint) != 16 {
				t.Fatalf("invalid diagnostic projection: %+v", v)
			}
			b, err := json.Marshal(r)
			must(t, err)
			var fields map[string]any
			must(t, json.Unmarshal(b, &fields))
			if len(fields) != 10 || fields["blocked"] != true || fields["settled"] != false || fields["retryAllowed"] != false {
				t.Fatal("incomplete safety labels")
			}
			id := u.p.Prior.identity()
			for _, forbidden := range []string{u.p.Prior.ID, hex.EncodeToString(id[:]), u.p.Prior.Source.Nonce, u.p.Prior.Source.Source,
				u.c.root, "/usr/bin/", "PID", "uidBase", "gidBase", "private host diagnostics", "credential", "ticket"} {
				if strings.Contains(string(b), forbidden) {
					t.Fatal("sensitive output", string(b))
				}
			}
			again, err := u.diagnose(t, t.Context())
			must(t, err)
			if again != r {
				t.Fatal("unstable diagnostic")
			}
			if _, err = u.c.Inspect(t.Context(), u.p.Prior.ID); !errors.Is(err, ErrPending) {
				t.Fatal("ordinary operations were unlocked")
			}
		})
	}
}

func TestPendingLostReplyAndUnknownStayBlocked(t *testing.T) {
	for _, tc := range []struct{ name, action, phase, reason string }{
		{"stop-vanished-monitor", "stop", "prior", "unverified-exit"},
		{"start-no-record", "start", "prior", "unverified-process"},
		{"other-init", "stop", "prior", "unverified-process"},
		{"probe-error", "stop", "advanced", "unverified-probe"},
		{"nonsettled", "start", "advanced", "unverified-probe"},
		{"pid-unstable", "stop", "prior", "unverified-probe"},
		{"unavailable", "start", "prior", "unverified-probe"},
		{"active-on-recorded-stop", "stop", "advanced", "unverified-process"},
		{"gone-after-start", "start", "advanced", "state-mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := pendingFixture(t, tc.action, tc.phase)
			switch tc.name {
			case "stop-vanished-monitor", "gone-after-start":
				u.h.running = false
			case "start-no-record", "other-init", "active-on-recorded-stop":
				u.h.running = true
				u.h.token = hash("other init")
			case "probe-error":
				u.h.fail = "info"
			case "nonsettled":
				u.h.malformed = "info"
			case "pid-unstable":
				u.h.changeProcess = true
			case "unavailable":
				u.h.unready = true
			}
			got, err := u.diagnose(t, t.Context())
			must(t, err)
			if got.data.Reason != tc.reason || got.data.Observation != "unknown" || !got.data.Blocked || got.data.Settled || got.data.RetryAllowed {
				t.Fatalf("turned uncertain result into evidence: %+v", got.data)
			}
		})
	}
}

func TestPendingNoReadbackForStaleOrForeignRecords(t *testing.T) {
	for _, name := range []string{"stale", "missing-record", "changed-owner", "wrong-config", "different-instance", "different-seal", "bad-action", "bad-counter", "zero-revision", "torn-marker", "hardlink", "cancel"} {
		t.Run(name, func(t *testing.T) {
			u := pendingFixture(t, "start", "prior")
			id := u.cur.ID
			rec := u.c.meta(id, ".json")
			marker := u.c.meta(id, ".pending")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "stale":
				u.cur.Revision += 2
				must(t, writeJSON(rec, u.cur, true))
			case "missing-record":
				must(t, os.Remove(rec))
			case "changed-owner":
				u.cur.Source.Nonce = NewID()
				must(t, writeJSON(rec, u.cur, true))
			case "wrong-config":
				must(t, writeAtomic(filepath.Join(u.c.dir(id), "config"), u.c.config(u.cur), true))
			case "different-instance":
				u.p.Request.ID = NewID()
				must(t, writeJSON(marker, u.p, true))
			case "different-seal":
				s := u.p.Prior.Source
				s.Nonce = NewID()
				must(t, writeJSON(filepath.Join(u.c.prep(s.Source), "seal.json"), s, true))
			case "bad-action":
				u.p.Request.Action = "status"
				must(t, writeJSON(marker, u.p, true))
			case "bad-counter":
				u.p.Prior.Revision = 3
				must(t, writeJSON(marker, u.p, true))
			case "zero-revision":
				u.p.Prior.Revision = 0
				must(t, writeJSON(marker, u.p, true))
			case "torn-marker":
				must(t, os.Truncate(marker, 11))
			case "hardlink":
				must(t, os.Link(marker, marker+".copy"))
			case "cancel":
				cancel()
			}
			got, err := u.diagnose(t, ctx)
			if err == nil || got != (PendingReport{}) || u.h.reads != 0 {
				t.Fatal("foreign or stale marker permitted LXC lookup")
			}
			if _, err := json.Marshal(got); err == nil {
				t.Fatal("serialized empty report")
			}
		})
	}
}
func TestPendingNoMarkerOrBadIDNeverQueriesProvider(t *testing.T) {
	c, h, op := fixture(t)
	for _, id := range []string{op.ID, "../../bad", strings.Repeat("0", 32), strings.Repeat("A", 32)} {
		if _, err := c.DiagnosePending(t.Context(), id); err == nil || len(h.calls) != 0 {
			t.Fatal("queried absent or unowned target")
		}
	}
}

func TestPendingUncommittedDoesNotAdoptMovedOrReplacedDisk(t *testing.T) {
	for _, name := range []string{"moved", "replaced", "duplicate", "stale-parent"} {
		t.Run(name, func(t *testing.T) {
			u := pendingFixture(t, "create", "uncommitted")
			original := u.p.Prior.Source
			src := filepath.Join(u.c.prep(original.Source), "rootfs")
			final := u.c.guestRoot(u.p.Prior)
			switch name {
			case "moved":
				must(t, os.Rename(src, final))
			case "replaced":
				must(t, os.Rename(src, src+".old"))
				must(t, os.Mkdir(src, 0700))
			case "duplicate":
				must(t, os.Mkdir(final, 0700))
			case "stale-parent":
				must(t, os.Chmod(filepath.Dir(final), 0711))
			}
			got, err := u.diagnose(t, t.Context())
			if name == "moved" {
				if err != nil || got.data.Observation != "unknown" || got.data.Journal != "uncommitted" || !got.data.Blocked {
					t.Fatal("registered an uncommitted disk")
				}
			} else if err == nil || got != (PendingReport{}) {
				t.Fatal("unowned disk treated as a valid stage")
			}
			if u.h.reads != 0 {
				t.Fatal("probed before bound record")
			}
		})
	}
}

func TestPendingProjectionRejectsUnsafeValues(t *testing.T) {
	u := pendingFixture(t, "stop", "prior")
	report, err := u.diagnose(t, t.Context())
	must(t, err)
	for _, alter := range []func(*pendingView){
		func(v *pendingView) { v.Blocked = false }, func(v *pendingView) { v.Settled = true }, func(v *pendingView) { v.RetryAllowed = true },
		func(v *pendingView) { v.IdentityHint = u.p.Prior.ID }, func(v *pendingView) { v.Action = "retry" },
		func(v *pendingView) { v.Journal = "unlocked" }, func(v *pendingView) { v.Reason = "/private/diagnostic" },
		func(v *pendingView) { v.Observation = "unknown" }, func(v *pendingView) { v.Reason = "unverified-exit" },
	} {
		invalid := report
		alter(&invalid.data)
		if b, e := invalid.MarshalJSON(); e == nil || len(b) != 0 {
			t.Fatal("projected unverified data")
		}
	}
}
