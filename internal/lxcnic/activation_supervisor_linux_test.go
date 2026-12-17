package lxcnic

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// The test transport is a pair of private anonymous pipes. Only a copy of
// this test binary sees them. Real app entrypoints do not accept this RPC.
type childExercise struct {
	Target cycleTarget
	Fault  string
}
type childWithdrawal struct {
	Bound    guardedRows
	Proposal withdrawalProposal
}
type childReply struct {
	Bound guardedRows
	Raw   string
}

// Run the existing coordinator in a real child. os.Exit deliberately
// skips the controller's defers and release callbacks, not just its reply.
func TestSupervisedCycleChild(t *testing.T) {
	if os.Getenv("FNOS_CYCLE_TEST_CHILD") == "hold" {
		var one [1]byte
		_, err := io.ReadFull(os.Stdin, one[:])
		check(t, err)
		return
	}
	if os.Getenv("FNOS_CYCLE_TEST_CHILD") != "yes" {
		return
	}
	out := os.NewFile(3, "controller-events")
	if out == nil {
		t.Fatal("missing private pipe")
	}
	defer out.Close()
	enc := json.NewEncoder(out)
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 128<<10))
	var in childExercise
	check(t, dec.Decode(&in))
	cwd, err := os.Getwd()
	check(t, err)
	if filepath.Base(cwd) != "nic" || !in.Target.valid() {
		t.Fatal("wrong fixture")
	}
	f := cycleLabAt(t, storage{dir: cwd, owner: uint32(os.Geteuid())}, in.Target)
	src := f.c
	f.c.review = func(ctx context.Context, r cycleReview) (cycleConsent, error) {
		want, err := src.review(ctx, r)
		check(t, err)
		check(t, enc.Encode(r))
		var got cycleConsent
		check(t, dec.Decode(&got))
		if got != want {
			t.Fatal("wrong review")
		}
		return got, nil
	}
	f.c.recovery.arm = func(ctx context.Context, p rollbackPlan) (rollbackWatch, error) {
		_, err := src.recovery.arm(ctx, p)
		check(t, err)
		check(t, enc.Encode(p))
		check(t, dec.Decode(&f.watch))
		return f.watch, nil
	}
	f.c.recovery.pin = func(ctx context.Context, b guardedRows, raw string) (guardedRows, error) {
		_, err := src.recovery.pin(ctx, b, raw)
		check(t, err)
		if in.Fault == "before-pin" {
			os.Exit(73)
		}
		check(t, enc.Encode(childReply{b, raw}))
		var got guardedRows
		check(t, dec.Decode(&got))
		if in.Fault == "no-local" || in.Fault == "wrong-digest" {
			os.Exit(73)
		}
		return got, nil
	}
	read, send := f.memoryChannel(controllerInsert, func(raw []byte) []byte {
		if f.stage != cutBefore || !f.owner {
			t.Fatal("repeated or unowned insertion")
		}
		f.stage = cutInserted
		return raw
	})
	f.c.attach = send
	f.c.read = func(ctx context.Context, s cycleSelection) ([]byte, error) {
		if f.stage == cutInserted && in.Fault != "ordinary" && in.Fault != "lost-ordinary" && in.Fault != "stale-proposal" {
			os.Exit(73)
		}
		return read(ctx, s)
	}
	f.c.recovery.remove = func(ctx context.Context, b guardedRows, req withdrawalProposal) ([]byte, error) {
		check(t, enc.Encode(childWithdrawal{b, req}))
		var raw []byte
		check(t, dec.Decode(&raw))
		if in.Fault == "lost-ordinary" || in.Fault == "stale-proposal" {
			os.Exit(73)
		}
		_, err := src.recovery.remove(ctx, b, req)
		return raw, err
	}
	proof, err := f.c.run(t.Context(), f.s, f.target)
	if in.Fault != "ordinary" || err != ErrPending || proof == [32]byte{} {
		t.Fatal("expected abrupt exit or pending exercise")
	}
}

// This outer test process survives both the controller and its supervisor.
// The supervisor exits after reaping its direct child and recording a mock
// CAS dispatch, before an acknowledgement. No orphan is needed.
type lostSupervisor struct {
	Dir      string
	Hold     [32]byte
	Approved Receipt
}

func checkSupervisorCrash(t *testing.T) {
	root := t.TempDir()
	exe, err := os.Executable()
	check(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSupervisorControllerLoss$/^supervisor-loss$")
	cmd.Env = []string{"FNOS_CYCLE_TEST_SUPERVISOR=crash", "TMPDIR=" + root, "GORACE=atexit_sleep_ms=0 halt_on_error=1"}
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	var e *exec.ExitError
	if !errors.As(err, &e) || e.ExitCode() != 74 {
		t.Fatal("wrong supervisor outcome", err)
	}
	var notice lostSupervisor
	check(t, json.Unmarshal(raw, &notice))
	rel, err := filepath.Rel(root, notice.Dir)
	if err != nil || !filepath.IsLocal(rel) || filepath.Base(rel) != "nic" || notice.Hold == [32]byte{} {
		t.Fatal("unexpected private fixture")
	}
	s := supervisorInputs{catalog: storage{dir: notice.Dir, owner: uint32(os.Geteuid())}}
	checkActivationReport(t, s.catalog, notice.Hold)
	checkHoldObservation(t, s.catalog, notice.Approved, OVSArchiveRef{}, OVSWithdrawalMarker)
	vault := s.privateVault()
	if d, err := vault.lock(); d != nil || err != ErrPending {
		t.Fatal("lost supervisor state was reusable", err)
	}
	for _, name := range []string{".armed", activationInsertName, ".withdrawal-attempted"} {
		st, err := os.Lstat(filepath.Join(vault.dir, name))
		if err != nil || st.Mode() != 0600 || st.Size() == 0 {
			t.Fatal("missing supervisor evidence", name)
		}
	}
}

func TestSupervisorControllerLoss(t *testing.T) {
	for _, fault := range []string{"abrupt", "supervisor-loss", "before-pin", "no-local", "wrong-digest", "damaged-copy", "rebound-local", "fence-damaged", "different-owner", "no-isolation", "drift", "fence-exists", "lost-remove", "not-absent", "ordinary", "lost-ordinary", "stale-proposal"} {
		t.Run(fault, func(t *testing.T) {
			if fault == "supervisor-loss" && os.Getenv("FNOS_CYCLE_TEST_SUPERVISOR") != "crash" {
				checkSupervisorCrash(t)
				return
			}
			f := newCycleLab(t)
			vault := (supervisorInputs{catalog: f.s}).privateVault()
			check(t, os.Mkdir(vault.dir, 0700))
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			exe, err := os.Executable()
			check(t, err)
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSupervisedCycleChild$")
			cmd.Env = []string{"FNOS_CYCLE_TEST_CHILD=yes", "GORACE=atexit_sleep_ms=0 halt_on_error=1"}
			cmd.Dir = f.s.dir
			cmd.Stderr = os.Stderr
			a, b, err := os.Pipe()
			check(t, err)
			defer b.Close()
			c, d, err := os.Pipe()
			check(t, err)
			defer c.Close()
			cmd.Stdin = a
			cmd.ExtraFiles = []*os.File{d}
			check(t, cmd.Start())
			check(t, a.Close())
			check(t, d.Close())
			started := false
			defer func() {
				if !started {
					cancel()
					_ = cmd.Wait()
				}
			}()
			enc := json.NewEncoder(b)
			dec := json.NewDecoder(io.LimitReader(c, 128<<10))
			check(t, enc.Encode(childExercise{f.target, fault}))
			var review cycleReview
			check(t, dec.Decode(&review))
			approval, err := f.c.review(ctx, review)
			check(t, err)
			check(t, enc.Encode(approval))
			var p rollbackPlan
			check(t, dec.Decode(&p))
			f.stage = cutInserted
			current := labRemoval(t, f.target.Intent)
			undo, err := f.target.Intent.rollback(current)
			check(t, err)
			var watch atomic.Pointer[rollbackWatch]
			var attempts, signals atomic.Int32
			s := supervisorInputs{target: f.target, approval: approval, epoch: [32]byte{41}, catalog: f.s}
			s.witness = func(_ context.Context, nonce [32]byte) (cycleWitness, error) {
				w := cycleWitness{s.epoch, nonce, watch.Load().ID, f.target.Link, true, true, true, true}
				if fault == "fence-damaged" {
					path := filepath.Join(vault.dir, ".withdrawal-attempted")
					if _, err := os.Lstat(path); err == nil {
						if err := os.Truncate(path, 1); err != nil {
							return cycleWitness{}, err
						}
					}
				}
				if fault == "different-owner" {
					w.Epoch[3]++
				}
				return w, nil
			}
			read, send := f.memoryChannel(supervisorWithdraw, func(raw []byte) []byte {
				if attempts.Add(1) != 1 {
					t.Error("repeated withdrawal")
					return nil
				}
				if _, err := os.Stat(filepath.Join(vault.dir, ".withdrawal-attempted")); err != nil {
					t.Error("dispatched without a fence")
					return nil
				}
				f.stage = cutRemoved
				if fault == "supervisor-loss" {
					if err := json.NewEncoder(os.Stdout).Encode(lostSupervisor{f.s.dir, p.Hold.Digest, f.target.Intent.Approved}); err != nil {
						os.Exit(75)
					}
					os.Exit(74)
				}
				if fault == "lost-remove" || fault == "lost-ordinary" {
					return nil
				}
				return raw
			})
			s.read = func(ctx context.Context, query cycleSelection) ([]byte, error) {
				raw, err := read(ctx, query)
				if err != nil {
					return nil, err
				}
				if fault == "drift" {
					db, e := strictActivationObject(raw)
					if e != nil {
						return nil, e
					}
					row(db, 6)["tag"] = 19
					raw = frame(db)
				}
				if fault == "not-absent" && f.stage == cutRemoved {
					return nil, ErrPending
				}
				return raw, nil
			}
			s.remove = func(ctx context.Context, grant switchGrant) ([]byte, error) {
				b := grant.order.binding()
				if b.Watch != *watch.Load() || b.Rows != current.Rows || grant.order.current != current || grant.order.fence != withdrawalFence(b, sha256.Sum256(undo.request)) {
					t.Error("unexpected withdrawal")
					return nil, ErrPending
				}
				return send(ctx, grant)
			}
			s.isolate = func(_ context.Context, plan rollbackPlan) error {
				if plan != p || signals.Add(1) != 1 {
					t.Error("wrong containment")
					return ErrPending
				}
				switch fault {
				case "rebound-local":
					path := filepath.Join(f.s.dir, activationInsertName)
					e := readInsertFixture(t, path)
					e.Record.Reply = append(e.Record.Reply, ' ')
					e.Digest = digest(e.Record)
					raw, err := json.Marshal(e)
					if err != nil {
						return err
					}
					return os.WriteFile(path, raw, 0600)
				case "damaged-copy":
					return os.Truncate(filepath.Join(vault.dir, activationInsertName), 2)
				case "fence-exists":
					return os.WriteFile(filepath.Join(vault.dir, ".withdrawal-attempted"), []byte("prior"), 0600)
				case "no-isolation":
					return ErrPending
				}
				return nil
			}
			for _, breakPlan := range []func(*rollbackPlan){
				func(p *rollbackPlan) { p.Hold.Digest[0]++ }, func(p *rollbackPlan) { p.Approval[0]++ },
				func(p *rollbackPlan) { p.Link.Identity[1]++ }, func(p *rollbackPlan) { p.Epoch[0]++ },
				func(p *rollbackPlan) { p.Until = time.Now().Add(-time.Second) },
				func(p *rollbackPlan) { p.Link.Switch.Socket.Inode++ },
			} {
				other := p
				breakPlan(&other)
				if got, err := s.armChild(cmd, other); err != ErrReview || got != nil {
					t.Fatal("armed on unapproved plan")
				}
			}
			g, err := s.armChild(cmd, p)
			check(t, err)
			started = true
			watch.Store(&g.watch)
			check(t, enc.Encode(g.watch))
			var event childReply
			if fault != "before-pin" {
				check(t, dec.Decode(&event))
				if fault == "wrong-digest" {
					event.Bound.ReplySHA256[0]++
				}
				ack, err := g.pin(ctx, event.Bound, event.Raw)
				if (err == nil) != (fault != "wrong-digest") {
					t.Fatal("unexpected pin result", err)
				}
				check(t, enc.Encode(ack))
			}
			if fault == "ordinary" || fault == "lost-ordinary" || fault == "stale-proposal" {
				var call childWithdrawal
				check(t, dec.Decode(&call))
				if fault == "stale-proposal" {
					call.Proposal.Current.PortVersion = rowID(787)
				}
				response, err := g.ordinary(ctx, call.Bound, call.Proposal)
				if (err == nil) != (fault == "ordinary") {
					t.Fatal("unexpected regular result", err)
				}
				check(t, enc.Encode(response))
			}
			var proof [32]byte
			select {
			case proof = <-g.done:
			case <-ctx.Done():
				t.Fatal("supervisor stuck")
			}
			wantAttempts := int32(0)
			switch fault {
			case "abrupt", "lost-remove", "not-absent", "ordinary", "lost-ordinary":
				wantAttempts = 1
			}
			select {
			case <-g.reaped:
			case <-ctx.Done():
				t.Fatal("missing wait result")
			}
			wantExit := 73
			if fault == "ordinary" {
				wantExit = 0
			}
			if cmd.ProcessState == nil || cmd.ProcessState.Pid() != g.arm.PID || cmd.ProcessState.ExitCode() != wantExit {
				t.Fatal("wrong child result", cmd.ProcessState)
			}
			if attempts.Load() != wantAttempts || signals.Load() != 1 || (proof != [32]byte{}) != (fault == "abrupt") {
				t.Fatal("unexpected loss result", attempts.Load(), signals.Load(), proof != [32]byte{})
			}
			if _, err := g.ordinary(ctx, event.Bound, withdrawalProposal{current, sha256.Sum256(undo.request)}); !errors.Is(err, ErrPending) || attempts.Load() != wantAttempts {
				t.Fatal("late controller retry")
			}
			if h, err := vault.lock(); h != nil || err == nil {
				t.Fatal("reused occupied supervisor directory")
			}
			checkActivationReport(t, f.s, p.Hold.Digest)
			want := OVSMatchingCopies
			switch fault {
			case "before-pin", "wrong-digest":
				want = OVSIntentOnly
			case "no-local":
				want = OVSSupervisorCopy
			case "damaged-copy", "rebound-local", "fence-damaged", "fence-exists":
				want = 0
			default:
				if wantAttempts == 1 {
					want = OVSWithdrawalMarker
				}
			}
			checkHoldObservation(t, f.s, f.target.Intent.Approved, OVSArchiveRef{}, want)
		})
	}
}

// Timeout requests containment, never guesses child death. After closing
// the owner's handle, even a new controller cannot reuse the same vault.
func TestSupervisorTimeoutAndReopen(t *testing.T) {
	f := newCycleLab(t)
	hold, err := sealActivation(f.target.Intent)
	check(t, err)
	p := rollbackPlan{Hold: hold, Link: f.target.Link, Epoch: [32]byte{42}, Approval: [32]byte{83}}
	signals := atomic.Int32{}
	s := supervisorInputs{target: f.target, epoch: p.Epoch, catalog: f.s,
		approval: cycleConsent{Consent{p.Approval, true, true, true, true}, true},
		witness:  f.c.witness, read: f.c.read, remove: func(context.Context, switchGrant) ([]byte, error) {
			t.Error("unexpected withdrawal")
			return nil, ErrPending
		},
		isolate: func(context.Context, rollbackPlan) error { signals.Add(1); return nil }}
	check(t, os.Mkdir(s.privateVault().dir, 0700))
	exe, err := os.Executable()
	check(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		a, b, err := os.Pipe()
		check(t, err)
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSupervisedCycleChild$")
		cmd.Env = []string{"FNOS_CYCLE_TEST_CHILD=hold", "GORACE=atexit_sleep_ms=0 halt_on_error=1"}
		cmd.Stdin = a
		check(t, cmd.Start())
		check(t, a.Close())
		p.Until = time.Now().Add(time.Second).UTC()
		g, err := s.armChild(cmd, p)
		if i == 0 {
			check(t, err)
			select {
			case proof := <-g.done:
				if proof != [32]byte{} || signals.Load() != 1 {
					t.Fatal("timeout was not held")
				}
			case <-ctx.Done():
				t.Fatal("no timeout")
			}
			select {
			case <-g.reaped:
				t.Fatal("timeout assumed exit")
			default:
			}
		} else if g != nil || err != ErrPrivate {
			t.Fatal("second supervisor reused a retained vault", err)
		}
		_, err = b.Write([]byte{1})
		check(t, err)
		check(t, b.Close())
		if g == nil {
			check(t, cmd.Wait())
		} else {
			select {
			case <-g.reaped:
			case <-ctx.Done():
				t.Fatal("child not reaped")
			}
			if !cmd.ProcessState.Success() {
				t.Fatal("unexpected child failure")
			}
		}
	}
}
