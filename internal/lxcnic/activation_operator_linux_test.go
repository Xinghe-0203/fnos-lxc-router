package lxcnic

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// The test binary supplies the only controller bootstrap and adapters. Run
// the ordinary testing harness inside the exact re-exec (not a shell or a
// second controller implementation) so its assertions also run under -race.
var privateControllerArgs []string

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == controllerArg {
		privateControllerArgs = os.Args[1:]
		os.Args = []string{os.Args[0], "-test.run=^TestOperatorWorker$"}
	}
	os.Exit(m.Run())
}

func TestOperatorWorker(t *testing.T) {
	if privateControllerArgs == nil {
		return
	}
	cwd, err := os.Getwd()
	check(t, err)
	if (filepath.Base(cwd) != "nic" && filepath.Base(cwd) != DirectoryName) || os.Getenv("FNOS_UNTRUSTED") != "" {
		t.Fatal("unexpected bootstrap")
	}
	s := storage{dir: cwd, owner: uint32(os.Geteuid())}
	scope := operatorScope{s}
	scope.controller(t.Context(), privateControllerArgs, func(ctx context.Context, target cycleTarget, round [32]byte) (controllerInputs, error) {
		if round != [32]byte{} {
			return testAuthenticatedController(t, ctx, s, target, round)
		}
		f := cycleLabAt(t, s, target)
		read, insert := f.memoryChannel(controllerInsert, func(raw []byte) []byte {
			if !f.owner || f.stage != cutBefore {
				t.Fatal("unowned insert")
			}
			if target.Intent.Attempt[15] == 2 {
				os.Exit(78)
			}
			f.stage = cutInserted
			return raw
		})
		return controllerInputs{
			acquire: func(ctx context.Context, t cycleTarget) (cycleLease, error) {
				l, err := f.c.acquire(ctx, t)
				release := l.release
				l.release = func(c context.Context) error {
					if err := release(c); err != nil {
						return err
					}
					return os.WriteFile(filepath.Join(filepath.Dir(cwd), "owner-released"), []byte("released"), 0600)
				}
				return l, err
			},
			witness: f.c.witness, attach: insert,
			bind: func(_ context.Context, w rollbackWatch) error {
				f.watch = w
				return nil
			},
			isolate: func(context.Context, rollbackPlan) error { return nil },
			read: func(ctx context.Context, q cycleSelection) ([]byte, error) {
				if q.cut == cutInserted && target.Intent.Attempt[15] == 3 {
					os.Exit(79)
				}
				if q.cut == cutRemoved {
					f.stage = cutRemoved
				}
				return read(ctx, q)
			},
		}, nil
	})
}

func operatorExercise(t *testing.T, fault string) {
	t.Helper()
	t.Setenv("FNOS_UNTRUSTED", "not-private")
	f := newCycleLab(t)
	switch fault {
	case "loss-before-pin":
		f.target.Intent.Attempt[15] = 2
	case "loss-after-handoff":
		f.target.Intent.Attempt[15] = 3
	default:
		f.target.Intent.Attempt[15] = 1
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	o := operatorInputs{supervisorInputs: supervisorInputs{catalog: f.s, target: f.target, epoch: [32]byte{41}}}
	check(t, os.Mkdir(o.privateVault().dir, 0700))
	var attempts, signals atomic.Int32
	o.read, o.remove = f.memoryChannel(supervisorWithdraw, func(raw []byte) []byte {
		if attempts.Add(1) != 1 {
			t.Error("duplicate withdrawal")
		}
		if _, err := os.Stat(filepath.Join(o.privateVault().dir, ".withdrawal-attempted")); err != nil {
			t.Error("unfenced withdrawal")
		}
		f.stage = cutRemoved
		switch fault {
		case "lost-reply":
			return nil
		case "cancel":
			cancel()
		}
		return raw
	})
	if fault == "drift-after-remove" {
		read := o.read
		o.read = func(ctx context.Context, q cycleSelection) ([]byte, error) {
			raw, err := read(ctx, q)
			if err != nil || q.cut != cutRemoved {
				return raw, err
			}
			db, e := strictActivationObject(raw)
			if e != nil {
				return nil, e
			}
			row(db, 0)["_version"] = uuidAtom(rowID(966))
			return frame(db), nil
		}
	}
	o.review = f.c.review
	o.approve = func(ctx context.Context, r operatorReview) (cycleConsent, error) {
		if r.Review != (cycleReview{f.target, f.review}) || r.Epoch != o.epoch || r.Child == os.Getpid() || r.Child <= 1 ||
			r.Challenge == f.review || r.Challenge == [32]byte{} || ctx.Err() != nil {
			t.Fatal("unbound approval")
		}
		d, err := f.s.lock()
		check(t, err)
		d.close()
		approved := cycleConsent{Consent{r.Challenge, true, true, true, true}, true}
		switch fault {
		case "replay":
			approved.Challenge = f.review
		case "not-isolated":
			approved.IsolatedAccessVLAN = false
		case "vault-replaced":
			path := o.privateVault().dir
			check(t, os.Rename(path, path+"-old"))
			check(t, os.Mkdir(path, 0700))
		}
		return approved, nil
	}
	o.bind = func(ctx context.Context, w rollbackWatch) error {
		if w.Plan.Epoch != o.epoch || w.Plan.Approval != f.review || w.ID == [32]byte{} || ctx.Err() != nil {
			t.Fatal("wrong watch")
		}
		if fault == "no-bind" {
			return ErrPending
		}
		f.watch = w
		f.stage = cutInserted
		return nil
	}
	o.witness = func(ctx context.Context, n [32]byte) (cycleWitness, error) {
		w := cycleWitness{o.epoch, n, f.watch.ID, f.target.Link, true, true, true, true}
		if fault == "different-owner" {
			w.Epoch[0]++
		}
		return w, nil
	}
	o.isolate = func(ctx context.Context, p rollbackPlan) error {
		if p.Epoch != o.epoch || p.Approval != f.review || signals.Add(1) != 1 {
			t.Error("wrong containment")
		}
		if fault == "receipt-lost" {
			path := filepath.Join(f.s.dir, activationInsertName)
			return os.Rename(path, filepath.Join(filepath.Dir(f.s.dir), "missing-receipt"))
		}
		if fault == "isolation-failed" {
			return ErrPending
		}
		return nil
	}
	scope := operatorScope{f.s}
	got, err := scope.supervise(ctx, o)
	var zero [32]byte
	if fault == "replay" || fault == "not-isolated" || fault == "vault-replaced" {
		wantErr := ErrReview
		if fault == "vault-replaced" {
			wantErr = ErrChanged
		}
		if err != wantErr || got != (operatorEvidence{}) || attempts.Load() != 0 || signals.Load() != 0 || f.review == zero {
			t.Fatal("stale authorization accepted", err)
		}
		d, err := f.s.lock()
		check(t, err)
		d.close()
		return
	}
	released, e := os.ReadFile(filepath.Join(filepath.Dir(f.s.dir), "owner-released"))
	if fault == "loss-before-pin" || fault == "loss-after-handoff" {
		if !os.IsNotExist(e) {
			t.Fatal("abrupt child ran defers")
		}
	} else if e != nil || string(released) != "released" {
		t.Fatal("early exit suppressed owner release", e)
	}
	wantAttempts, wantSignals := int32(1), int32(1)
	switch fault {
	case "different-owner":
		wantAttempts, wantSignals = 0, 0
	case "no-bind", "loss-before-pin":
		wantAttempts = 0
	}
	if err != ErrPending || (got.Ordinary != zero) != (fault == "ordinary") || (got.AfterLoss != zero) != (fault == "loss-after-handoff") ||
		signals.Load() != wantSignals || attempts.Load() != wantAttempts {
		t.Fatal("wrong process result", err, got.Ordinary != zero, got.AfterLoss != zero, signals.Load(), attempts.Load())
	}
	hold, err := sealActivation(f.target.Intent)
	check(t, err)
	checkActivationReport(t, f.s, hold.Digest)
	if next, err := scope.supervise(t.Context(), o); err != ErrPending || next != (operatorEvidence{}) || attempts.Load() != wantAttempts || signals.Load() != wantSignals {
		t.Fatal("replayed pending operation", err)
	}
}

func TestOperatorProcess(t *testing.T) {
	for _, fault := range []string{"ordinary", "loss-before-pin", "loss-after-handoff", "replay", "not-isolated", "different-owner", "no-bind", "lost-reply", "isolation-failed", "cancel", "vault-replaced", "drift-after-remove", "receipt-lost"} {
		t.Run(fault, func(t *testing.T) { operatorExercise(t, fault) })
	}
}

func TestOperatorFrameRefusal(t *testing.T) {
	for _, raw := range []string{
		`{"Stage":"watch","Data":1}`,
		`{"Stage":"arm","Data":1,"Data":2}`,
		`{"Stage":"arm","Data":1,"Other":true}`,
		`{"Stage":"arm","Data":1}{}`,
		`{"Stage":"arm","data":1}`,
		`{"Stage":"arm","Data":null}`,
		"oversize", "truncated", "cancel",
	} {
		t.Run(raw, func(t *testing.T) {
			in, out, err := os.Pipe()
			check(t, err)
			defer in.Close()
			defer out.Close()
			n := len(raw)
			switch raw {
			case "oversize":
				n = operatorFrameLimit + 1
			case "truncated":
				n++
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if raw == "cancel" {
				time.AfterFunc(time.Millisecond, cancel)
			} else {
				_, err = out.Write(append(binary.BigEndian.AppendUint32(nil, uint32(n)), raw...))
				check(t, err)
				check(t, out.Close())
			}
			v, err := receiveOperator[int](ctx, operatorPipe{in: in}, "arm")
			if v != 0 || err != ErrPending {
				t.Fatal("accepted a foreign or incomplete frame")
			}
		})
	}
}

func TestOperatorNoBorrowedAuthority(t *testing.T) {
	f := newCycleLab(t)
	denied := func(context.Context, cycleReview) (cycleConsent, error) {
		t.Fatal("review requested without a valid scope")
		return cycleConsent{}, ErrReview
	}
	o := operatorInputs{
		supervisorInputs: supervisorInputs{
			catalog: f.s, target: f.target, epoch: [32]byte{41}, witness: f.c.witness, read: f.c.read,
			remove: f.c.attach, isolate: f.c.recovery.isolate,
		},
		review: denied, approve: func(context.Context, operatorReview) (cycleConsent, error) {
			t.Fatal("early approval")
			return cycleConsent{}, ErrReview
		},
		bind: func(context.Context, rollbackWatch) error { t.Fatal("early bind"); return ErrReview },
	}
	check(t, os.Mkdir(o.privateVault().dir, 0700))
	if got, err := rootOperatorScope().supervise(t.Context(), o); got != (operatorEvidence{}) || err != ErrReview {
		t.Fatal("root scope accepted a borrowed catalog")
	}
	scope := operatorScope{f.s}
	for _, edit := range []func(*operatorInputs){
		func(o *operatorInputs) { o.approval.OneIsolatedAttachAndRemove = true },
		func(o *operatorInputs) { o.target.Intent.Approved.Revision++ },
		func(o *operatorInputs) { o.epoch = [32]byte{} },
		func(o *operatorInputs) { o.review = nil },
		func(o *operatorInputs) { o.approve = nil },
		func(o *operatorInputs) { o.bind = nil },
		func(o *operatorInputs) { o.remove = nil },
		func(o *operatorInputs) { o.isolate = nil },
	} {
		changed := o
		edit(&changed)
		if got, err := scope.supervise(t.Context(), changed); got != (operatorEvidence{}) || err != ErrReview {
			t.Fatal("unapproved actor admitted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := scope.supervise(ctx, o); got != (operatorEvidence{}) || err != context.Canceled {
		t.Fatal("canceled launch")
	}
}

// Preserve the exact original diagnostic domain, fields and order.
func TestOperatorDigestCompatibility(t *testing.T) {
	f := newCycleLab(t)
	_, order := f.wireOrders()
	b, after := order.binding(), order.current
	restored := after
	restored.Current.Sequence++
	want := digest(struct {
		Scope             string
		Bound             guardedRows
		Inserted, Removed removalPin
	}{"fnos-lxc-isolated-removal-evidence/v1", b, after, restored})
	if got := isolatedRemovalDigest(b, after, restored); got != want || got == isolatedRemovalDigest(b, restored, after) {
		t.Fatal("changed the original removal evidence")
	}
}

// An insert acknowledgement can be larger than a kernel pipe buffer.
// The frame must retain its exact bytes without needing a second attempt.
func TestOperatorFrameCapacity(t *testing.T) {
	in, out, err := os.Pipe()
	check(t, err)
	defer in.Close()
	defer out.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	f := newCycleLab(t)
	_, undo := f.wireOrders()
	raw := make([]byte, maxActivationReply)
	for i := range raw {
		raw[i] = byte(i)
	}
	p := operatorPipe{in, out}
	sent := make(chan error, 1)
	go func() { sent <- sendOperator(ctx, p, "pin", operatorPin{undo.binding(), raw}) }()
	got, err := receiveOperator[operatorPin](ctx, p, "pin")
	check(t, err)
	check(t, <-sent)
	if got.Bound != undo.binding() || string(got.Raw) != string(raw) {
		t.Fatal("receipt payload changed")
	}
	if err := sendOperator(ctx, p, "pin", make([]byte, operatorFrameLimit)); err != ErrPending {
		t.Fatal("oversized frame written")
	}
}
