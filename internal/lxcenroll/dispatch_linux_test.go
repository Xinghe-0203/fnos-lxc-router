package lxcenroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/lxclocal"
)

// Everything privileged is a test double. Real filesystem operations touch
// only a private temporary directory owned by the current test user.
type fixture struct {
	t                                     *testing.T
	ctl                                   controller
	op                                    lxclocal.Status
	key                                   *ecdsa.PrivateKey
	peer                                  [32]byte
	now                                   time.Time
	snapshots, dispatches, prompts, reads int
	prompt                                string
	signature                             [64]byte
	confirm                               func()
	changeSnapshot                        func(*lxclocal.Snapshot)
	result                                func(*lxclocal.Status) error
	observe                               func(*lxclocal.Evidence) error
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T, revision uint64) *fixture {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "enrollment")
	must(t, os.Mkdir(dir, 0700))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	f := &fixture{t: t, peer: [32]byte{1}, now: time.Now(), key: key, op: lxclocal.Status{
		ID: strings.Repeat("ab", 16), Identity: sha256.Sum256([]byte("private identity")),
		Revision: revision, State: string(state(revision)),
	}}
	f.ctl = controller{store{dir, uint32(os.Geteuid()), uint32(os.Getegid()), func() bool { return true }}, f, func() time.Time { return f.now }}
	public := elliptic.Marshal(key.Curve, key.X, key.Y)
	raw, err := json.Marshal(enrollment{"fnos-router/lxc-pin/v1", f.op.ID, hex.EncodeToString(f.op.Identity[:]), revision, hex.EncodeToString(public)})
	must(t, err)
	must(t, os.WriteFile(f.path(pinName), raw, 0400))
	return f
}

func (f *fixture) path(leaf string) string { return filepath.Join(f.ctl.store.path, leaf) }
func (f *fixture) file(leaf string) string {
	b, err := os.ReadFile(f.path(leaf))
	must(f.t, err)
	return string(b)
}
func (f *fixture) absent(leaf string) {
	f.t.Helper()
	if _, err := os.Lstat(f.path(leaf)); !os.IsNotExist(err) {
		f.t.Fatalf("unexpected record: %s", leaf)
	}
}

func (f *fixture) Peer(context.Context) [32]byte { return f.peer }
func (f *fixture) Confirm(ctx context.Context, prompt string) ([64]byte, error) {
	f.prompts++
	f.prompt = prompt
	sum := sha256.Sum256([]byte(prompt))
	r, s, err := ecdsa.Sign(rand.Reader, f.key, sum[:])
	must(f.t, err)
	r.FillBytes(f.signature[:32])
	s.FillBytes(f.signature[32:])
	if f.confirm != nil {
		f.confirm()
	}
	return f.signature, nil
}

func (f *fixture) Snapshot(ctx context.Context, req lxclocal.Request) (lxclocal.Snapshot, error) {
	f.snapshots++
	if req != (lxclocal.Request{Action: req.Action, ID: f.op.ID}) || ctx.Err() != nil {
		f.t.Fatal("escaped pinned request")
	}
	s := lxclocal.Snapshot{Identity: f.op.Identity, Revision: f.op.Revision, State: f.op.State}
	if req.Action == "status" {
		s.State = "bound"
	}
	if f.changeSnapshot != nil {
		f.changeSnapshot(&s)
	}
	return s, nil
}

func (f *fixture) CompareAndRunBefore(ctx context.Context, req lxclocal.Request, snap lxclocal.Snapshot, until time.Time) (lxclocal.Status, error) {
	f.dispatches++
	if req != (lxclocal.Request{Action: req.Action, ID: f.op.ID}) || snap.Identity != f.op.Identity || snap.Revision != f.op.Revision ||
		ctx.Err() != nil || !f.now.Before(until) || until.Sub(f.now) > time.Minute {
		f.t.Fatal("command scope or deadline changed")
	}
	switch req.Action {
	case "status":
		f.absent(pendingName)
	case "start", "stop":
		var intent receipt
		if !canonical(f.file(pendingName), &intent) || intent.Revision != f.op.Revision+1 || string(intent.Action) != req.Action ||
			intent.Enrollment != digest(f.file(pinName)) || intent.Approval != digest(f.prompt+string(f.signature[:])) {
			f.t.Fatal("issued without consuming exact authorization")
		}
		f.op.Revision++
		f.op.State = string(state(f.op.Revision))
	default:
		f.t.Fatal("unexpected action")
	}
	out := f.op
	if f.result != nil {
		err := f.result(&out)
		return out, err
	}
	return out, nil
}
func (f *fixture) Inspect(ctx context.Context, id string) (lxclocal.Evidence, error) {
	f.reads++
	if id != f.op.ID || ctx.Err() != nil {
		f.t.Fatal("wrong readback target")
	}
	seen := lxclocal.Evidence{Status: f.op, NoNIC: true}
	if seen.State == "running" {
		seen.PID = 42
		seen.InitGeneration = [32]byte{1}
	}
	if f.observe != nil {
		err := f.observe(&seen)
		return seen, err
	}
	return seen, nil
}

func (f *fixture) expect(action Action, want State, wantErr error) {
	f.t.Helper()
	got, err := f.ctl.run(f.t.Context(), action, f)
	if got != want || err != wantErr {
		f.t.Fatalf("%s: got %q/%v, want %q/%v", action, got, err, want, wantErr)
	}
}

func TestOneAuthorizedDiskOnlyGuest(t *testing.T) {
	f := newFixture(t, 2)
	f.expect(Status, Stopped, nil)
	f.absent(lastName)
	f.expect(Stop, "", ErrClosed)
	f.expect(Start, Running, nil)
	first := f.prompt
	if strings.Contains(first, f.op.ID) || strings.Contains(first, hex.EncodeToString(f.op.Identity[:])) || strings.Contains(first, f.ctl.store.path) ||
		!strings.Contains(first, `"action":"start","before":"stopped","after":"running"`) ||
		!strings.Contains(first, digest(f.file(pinName))) {
		t.Fatalf("unsafe prompt: %s", first)
	}
	last := f.file(lastName)
	f.expect(Start, "", ErrClosed)
	f.expect(Status, Running, nil)
	if f.file(lastName) != last || f.prompts != 1 || f.reads != 1 {
		t.Fatal("read changed checkpoint or asked to sign")
	}
	f.expect(Stop, Stopped, nil)
	if f.prompt == first || f.file(lastName) == last || f.op.Revision != 4 || f.prompts != 2 || f.dispatches != 4 || f.reads != 2 {
		t.Fatal("transition count or receipt binding")
	}
	f.absent(pendingName)
	f.expect(Status, Stopped, nil)
}

func TestNeverAutoAuthorizeOrReplay(t *testing.T) {
	for _, test := range []string{"wrong key", "bad signature", "replay", "lost peer", "cancel", "backwards", "expired", "snapshot", "changed mode", "changed pin", "changed path"} {
		t.Run(test, func(t *testing.T) {
			f := newFixture(t, 2)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test == "wrong key" {
				f.key = newFixture(t, 2).key
			}
			if test == "replay" {
				f.confirm = cancel
				if _, err := f.ctl.run(ctx, Start, f); err != ErrClosed {
					t.Fatal("first review not cancelled")
				}
				ctx = t.Context()
			}
			oldSig, oldPrompt := f.signature, f.prompt
			f.confirm = func() {
				switch test {
				case "bad signature":
					f.signature[0] ^= 1
				case "replay":
					if oldPrompt == f.prompt {
						t.Fatal("nonce repeated")
					}
					f.signature = oldSig
				case "lost peer":
					f.peer[0]++
				case "cancel":
					cancel()
				case "backwards":
					f.now = f.now.Add(-time.Second)
				case "expired":
					f.now = f.now.Add(time.Minute)
				case "snapshot":
					f.changeSnapshot = func(s *lxclocal.Snapshot) { s.Revision += 2 }
				case "changed mode":
					must(t, os.Chmod(f.path(pinName), 0600))
				case "changed pin":
					same := f.file(pinName)
					must(t, os.Rename(f.path(pinName), f.path("../old")))
					must(t, os.WriteFile(f.path(pinName), []byte(same), 0400))
				case "changed path":
					same := f.file(pinName)
					must(t, os.Rename(f.ctl.store.path, f.ctl.store.path+".old"))
					must(t, os.Mkdir(f.ctl.store.path, 0700))
					must(t, os.WriteFile(f.path(pinName), []byte(same), 0400))
				}
			}
			if got, err := f.ctl.run(ctx, Start, f); err != ErrClosed || got != "" || f.dispatches != 0 {
				t.Fatalf("unapproved dispatch: %s %v", got, err)
			}
			f.absent(pendingName)
			f.absent(lastName)
		})
	}
}

func TestFencesScopeAndEnrollment(t *testing.T) {
	f := newFixture(t, 2)
	for _, invalid := range []Action{"", "create", "connect", "force-stop", "restart", "status ", "STOP", "start/../../x", "download"} {
		f.expect(invalid, "", ErrClosed)
	}
	f.peer = [32]byte{}
	f.expect(Status, "", ErrClosed)
	if f.snapshots != 0 || f.dispatches != 0 || f.prompts != 0 {
		t.Fatal("malformed or unauthenticated request reached backend")
	}
	f = newFixture(t, math.MaxUint64)
	f.expect(Stop, "", ErrClosed)
	if f.prompts != 0 {
		t.Fatal("revision overflow admitted")
	}
	for _, change := range []func(*lxclocal.Snapshot){
		func(s *lxclocal.Snapshot) { s.Identity[0] ^= 1 },
		func(s *lxclocal.Snapshot) { s.Revision += 2 },
		func(s *lxclocal.Snapshot) { s.PreparedIdentity[0] = 9 },
		func(s *lxclocal.Snapshot) { s.State = "bound" },
	} {
		f := newFixture(t, 2)
		f.changeSnapshot = change
		f.expect(Start, "", ErrClosed)
		if f.dispatches != 0 || f.prompts != 0 {
			t.Fatal("adopted a different subject")
		}
	}
}

func TestAnyPostAdmissionDoubtLeavesHold(t *testing.T) {
	for _, test := range []string{"lost response", "native pending", "changed identity", "wrong target", "wrong revision", "wrong state", "peer vanished", "pin swap", "marker replaced", "nic", "read failed", "status drift", "lingering pid", "stale generation"} {
		t.Run(test, func(t *testing.T) {
			f := newFixture(t, 3)
			f.result = func(out *lxclocal.Status) error {
				switch test {
				case "lost response":
					return errors.New("transport")
				case "native pending":
					return lxclocal.ErrPending
				case "changed identity":
					out.Identity[0] ^= 1
				case "wrong target":
					out.ID = "other"
				case "wrong revision":
					out.Revision++
				case "wrong state":
					out.State = "running"
				case "peer vanished":
					f.peer = [32]byte{}
				case "pin swap":
					must(t, os.Chmod(f.path(pinName), 0600))
				case "marker replaced":
					same := f.file(pendingName)
					must(t, os.Rename(f.path(pendingName), f.path("../old")))
					must(t, os.WriteFile(f.path(pendingName), []byte(same), 0600))
				}
				return nil
			}
			f.observe = func(e *lxclocal.Evidence) error {
				switch test {
				case "nic":
					e.NoNIC = false
				case "read failed":
					return errors.New("no confirmation")
				case "status drift":
					e.Revision += 2
				case "lingering pid":
					e.PID = 42
				case "stale generation":
					e.InitGeneration[0] = 1
				}
				return nil
			}
			f.expect(Stop, "", ErrHeld)
			hold := f.file(pendingName)
			f.peer = [32]byte{1}
			// Attempt another independent call, not a continuation of the first.
			for _, a := range []Action{Status, Start, Stop} {
				f.expect(a, "", ErrHeld)
			}
			if f.dispatches != 1 || f.prompts != 1 || f.file(pendingName) != hold {
				t.Fatal("hold replayed or removed")
			}
			f.absent(lastName)
		})
	}
}

func TestLeaseHeldAcrossApproval(t *testing.T) {
	f := newFixture(t, 2)
	f.confirm = func() {
		f.expect(Start, "", ErrBusy)
		f.expect(Status, "", ErrBusy)
	}
	f.expect(Start, Running, nil)
	if f.dispatches != 1 || f.prompts != 1 {
		t.Fatal("duplicate command or approval")
	}
}

func TestAdmissionDeadlineNeverRefreshedOrUsedToForceStop(t *testing.T) {
	f := newFixture(t, 3)
	begin := f.now
	f.confirm = func() { f.now = begin.Add(58 * time.Second) }
	f.result = func(out *lxclocal.Status) error { f.now = begin.Add(70 * time.Second); return nil }
	f.expect(Stop, Stopped, nil)
	if f.dispatches != 1 || f.reads != 1 {
		t.Fatal("long shutdown failed")
	}
}
