package lxcnic

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Explicitly synthetic authorities. Not a single key, signer, fixture or
// alternate entry point is part of router-lxc-ovs-lab or the manager.
type labFixture struct {
	Assignment labAssignment
	Fault      string
}

func fixtureKey(index int) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(fmt.Sprintf("unit-test-only/independent-lab/%d", index)))
	return ed25519.NewKeyFromSeed(seed[:])
}
func fixturePins() labPins {
	var p labPins
	for n := range p {
		copy(p[n][:], fixtureKey(n).Public().(ed25519.PublicKey))
	}
	return p
}

func syntheticLab(t *testing.T, fault string) (*cycleLab, labFixture) {
	t.Helper()
	f := newCycleLab(t)
	vault := (supervisorInputs{catalog: f.s}).privateVault().dir
	check(t, os.Mkdir(vault, 0700))
	p, err := (operatorScope{f.s}).prepareLab(t.Context(), f.target.Intent.Approved)
	check(t, err)
	g := vethFixture(t).checks.bound
	g.Owner.Target = f.target
	a := labAssignment{Prepared: p, Launch: [32]byte{31}, Containment: [32]byte{51}, Generation: g, Until: time.Now().Add(100 * time.Second).UTC()}
	fixture := labFixture{a, fault}
	raw, err := json.Marshal(fixture)
	check(t, err)
	check(t, os.WriteFile(filepath.Join(filepath.Dir(f.s.dir), "independent.test"), raw, 0600))
	return f, fixture
}

// Only TestOperatorWorker enters this path, via the real /proc/self/exe
// child and inherited private pipes. This file is synthetic input; no
// production or user-supplied key, file or socket is involved.
func testAuthenticatedController(t *testing.T, ctx context.Context, s storage, target cycleTarget, id [32]byte) (controllerInputs, error) {
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(s.dir), "independent.test"))
	check(t, err)
	var g labFixture
	check(t, json.Unmarshal(raw, &g))
	if g.Fault == "child-round" {
		g.Assignment.Launch[0]++
	}
	f := cycleLabAt(t, s, target)
	return g.Assignment.controller(ctx, fixturePins(), g.port(f, controllerInsert), target, id, s)
}

func (g labFixture) port(f *cycleLab, role writeRole) labPort {
	t, a := f.t, g.Assignment
	base := filepath.Dir(f.s.dir)
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(base, name))
		return err == nil
	}
	// An append-only shared synthetic switch. A SELECT is never allowed to
	// advance the phase: the other process must have issued the exact CAS.
	commit := func(name string, b []byte) {
		fd, err := os.OpenFile(filepath.Join(base, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		check(t, err)
		_, err = fd.Write(b)
		check(t, err)
		check(t, fd.Sync())
		check(t, fd.Close())
	}
	i := f.target.Intent
	insert, err := i.attach()
	check(t, err)
	undo, err := i.rollback(labRemoval(t, i))
	check(t, err)
	preflight := role == supervisorWithdraw
	p := labPort{}
	if a.Transfer != (vethOVSRef{}) {
		p.custody = fixtureCustodyClient(filepath.Join(base, "fixture-authority"))
	}
	p.open = func(ctx context.Context) (net.Conn, func() (switchEndpoint, error), error) {
		stream := &selectStream{t: t, respond: func(raw []byte) []byte {
			if preflight {
				preflight = false
				obj, err := strictActivationObject(raw)
				check(t, err)
				id := obj["id"].(string)
				expected, err := selectOnly(i.Pin, id)
				check(t, err)
				if !bytes.Equal(raw, expected) {
					t.Fatal("not a private preflight")
				}
				db := labDB()
				db["id"] = id
				return frame(db)
			}
			switch {
			case bytes.Equal(raw, insert.request):
				if role != controllerInsert || !exists(filepath.Join(filepath.Base(f.s.dir), activationPendingName)) ||
					!exists(".fnos-lxc-supervision/.armed") || !exists("controller-bound") ||
					!exists("supervisor-bound") || !exists("held") {
					t.Fatal("unwatched or unowned insertion")
				}
				commit("insert", raw)
				return frame(txReply(insert))
			case bytes.Equal(raw, undo.request):
				if role != supervisorWithdraw || !exists("insert") || !exists(".fnos-lxc-supervision/.withdrawal-attempted") ||
					!exists(filepath.Join(filepath.Base(f.s.dir), activationInsertName)) || !exists(".fnos-lxc-supervision/"+activationInsertName) {
					t.Fatal("unfenced or unowned withdrawal")
				}
				commit("withdraw", raw)
				if g.Fault == "lost-reply" {
					return nil
				}
				return frame(txReply(undo))
			}
			if exists("withdraw") {
				f.stage = cutRemoved
			} else if exists("insert") {
				if role == controllerInsert && (g.Fault == "loss" || g.Fault == "loss-replaced-receipt") {
					os.Exit(79)
				}
				f.stage = cutInserted
			}
			return f.snapshotBytes(raw)
		}}
		return stream, func() (switchEndpoint, error) {
			e := f.target.Link.Switch
			if role == controllerInsert && g.Fault == "wrong-switch" {
				e.Start++
			}
			return e, nil
		}, nil
	}
	vault := filepath.Join(base, ".fnos-lxc-supervision")
	replace := func(name string) {
		path := filepath.Join(vault, name)
		raw, err := os.ReadFile(path)
		check(t, err)
		check(t, os.Rename(path, filepath.Join(base, "old-journal")))
		check(t, os.WriteFile(path, raw, 0600))
	}
	var mu sync.Mutex
	seen := map[[32]byte]bool{}
	var prior labVerdict
	var priorSignature [64]byte
	p.answer = func(ctx context.Context, q labQuestion) (labVerdict, [64]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if q.Round != a.id(fixturePins()) || q.Nonce == [32]byte{} || seen[q.Nonce] || q.Role != role || q.PID != os.Getpid() {
			t.Error("unscoped or replayed question")
			return labVerdict{}, [64]byte{}, ErrReview
		}
		seen[q.Nonce] = true
		key := labOwner
		if role == supervisorWithdraw {
			key = labGuardian
		}
		v := labVerdict{Question: digest(q), Confirmed: true}
		switch q.Action {
		case labReview, labApprove:
			d, err := f.s.lock()
			if a.Transfer == (vethOVSRef{}) {
				check(t, err)
				d.close()
			} else if d != nil || err != ErrPending {
				t.Fatal("ordinary access accepted a native handoff", err)
			}
			if q.Review.Review.Target != f.target || role != supervisorWithdraw {
				t.Fatal("wrong target")
			}
			challenge := q.Review.Review.Challenge
			key = labReviewer
			if q.Action == labApprove {
				key = labApprover
				challenge = q.Review.Challenge
				if g.Fault == "one-signer" {
					key = labReviewer
				}
				if g.Fault == "declined" {
					v.Confirmed = false
				}
				if g.Fault == "approval-replay" {
					return prior, priorSignature, nil
				}
			}
			v.Consent = cycleConsent{Consent{challenge, true, true, true, true}, true}
			if g.Fault == "partial" {
				v.Consent.IndependentManagement = false
			}
		case labAcquire:
			commit("held", []byte("exclusive"))
		case labBind:
			name := "controller-bound"
			if role == supervisorWithdraw {
				name = "supervisor-bound"
				if g.Fault == "replaced-arm-on-bind" {
					replace(".armed")
				}
			}
			commit(name, []byte("bound"))
			if g.Fault == "refuse-bind" {
				v.Confirmed = false
			}
		case labWitness:
			if role == supervisorWithdraw && g.Fault == "replaced-fence-on-witness" &&
				exists(".fnos-lxc-supervision/.withdrawal-attempted") && !exists("old-journal") {
				replace(".withdrawal-attempted")
			}
			v.Witness = cycleWitness{a.Generation.Owner.Epoch, q.Nonce, q.Watch.ID, f.target.Link, true, true, true, true}
			if g.Fault == "no-isolation" && role == controllerInsert && q.Watch.ID != [32]byte{} {
				v.Witness.Isolated = false
			}
		case labContain:
			if role == supervisorWithdraw {
				commit("contained", []byte("retained"))
				if g.Fault == "lost-guard" {
					v.Confirmed = false
				}
				// After ordinary withdrawal but before closeout; on child
				// loss this callback precedes the one possible withdrawal.
				switch g.Fault {
				case "lost-vault-receipt":
					check(t, os.Rename(filepath.Join(vault, activationInsertName), filepath.Join(base, "lost-receipt")))
				case "lost-vault-fence":
					check(t, os.Truncate(filepath.Join(vault, ".withdrawal-attempted"), 1))
				case "replaced-vault-arm":
					replace(".armed")
				case "replaced-vault-receipt", "loss-replaced-receipt":
					replace(activationInsertName)
				case "replaced-vault-fence":
					replace(".withdrawal-attempted")
				}
			}
		case labRelease:
			commit("released", []byte("released"))
			if g.Fault == "bad-release" {
				v.Confirmed = false
			}
		case labRetained:
			raw, err := os.ReadFile(filepath.Join(base, "private-copy"))
			if err != nil || sha256.Sum256(raw) != q.Evidence || role != supervisorWithdraw {
				t.Error("unverified capture")
				v.Confirmed = false
			}
			if g.Fault == "archive-not-attested" {
				key = labOwner
			}
		case labAdmit:
			if g.Fault == "provider-error" {
				return labVerdict{}, [64]byte{}, errors.New("private material")
			}
		default:
			t.Fatal("unrecognized request")
		}
		h := v.signed()
		var sig [64]byte
		copy(sig[:], ed25519.Sign(fixtureKey(key), h[:]))
		if q.Action == labReview {
			prior, priorSignature = v, sig
		}
		if q.Action == labAdmit && g.Fault == "wrong-key" {
			sig[2]++
		}
		return v, sig, nil
	}
	if role == supervisorWithdraw {
		p.retain = func(ctx context.Context, r supervisorReadback) ([32]byte, error) {
			if !exists("contained") || !exists("withdraw") || r.Schema != captureSchema || r.Bound.Watch.Plan.Link != f.target.Link ||
				len(r.Reads[2].Reply) == 0 || len(r.UndoReply) == 0 || ctx.Err() != nil {
				t.Fatal("partial readback")
			}
			raw, err := json.Marshal(r)
			check(t, err)
			commit("private-copy", raw)
			if g.Fault == "lost-archive" {
				return [32]byte{}, nil
			}
			saved, err := os.ReadFile(filepath.Join(base, "private-copy"))
			return sha256.Sum256(saved), err
		}
	}
	return p
}

func TestAuthenticatedOperator(t *testing.T) {
	for _, fault := range []string{
		"ordinary", "loss", "lost-reply", "one-signer", "declined", "partial", "child-round", "approval-replay",
		"wrong-key", "provider-error", "wrong-switch", "refuse-bind", "no-isolation", "lost-guard", "bad-release",
		"lost-archive", "archive-not-attested", "replaced-arm-on-bind", "lost-vault-receipt", "lost-vault-fence",
		"replaced-vault-arm", "replaced-vault-receipt", "replaced-vault-fence", "loss-replaced-receipt",
		"replaced-fence-on-witness",
	} {
		t.Run(fault, func(t *testing.T) {
			f, g := syntheticLab(t, fault)
			s := operatorScope{f.s}
			p := g.port(f, supervisorWithdraw)
			h, err := s.runLab(t.Context(), g.Assignment, fixturePins(), p)
			archive := fault == "ordinary" || fault == "loss"
			if err == nil || strings.Contains(err.Error(), "private material") || (h != [32]byte{}) != archive {
				t.Fatal("wrong outcome or leaked private state", h, err)
			}
			dir := filepath.Dir(f.s.dir)
			stored := archive || fault == "lost-archive" || fault == "archive-not-attested"
			withdrawn := stored || fault == "lost-reply" || fault == "lost-guard" || fault == "bad-release" ||
				strings.HasPrefix(fault, "lost-vault-") || strings.HasPrefix(fault, "replaced-vault-")
			inserted := withdrawn || fault == "loss-replaced-receipt" || fault == "replaced-fence-on-witness"
			for name, want := range map[string]bool{"insert": inserted, "withdraw": withdrawn, "private-copy": stored} {
				_, e := os.Stat(filepath.Join(dir, name))
				if (e == nil) != want {
					t.Fatal("unexpected write count", name, e, err)
				}
			}
			if archive {
				raw, e := os.ReadFile(filepath.Join(dir, "private-copy"))
				check(t, e)
				var r supervisorReadback
				check(t, json.Unmarshal(raw, &r))
				if sha256.Sum256(raw) != h || (r.Evidence.AfterLoss != [32]byte{}) != (fault == "loss") ||
					(r.Evidence.Ordinary != [32]byte{}) != (fault == "ordinary") {
					t.Fatal("wrong archived path")
				}
			}
			if inserted || fault == "no-isolation" || fault == "refuse-bind" || fault == "replaced-arm-on-bind" {
				if err != ErrPending {
					t.Fatal("pending state lost", err)
				}
				hold, e := sealActivation(f.target.Intent)
				check(t, e)
				checkActivationReport(t, f.s, hold.Digest)
				if h, e := s.runLab(t.Context(), g.Assignment, fixturePins(), p); h != [32]byte{} || e != ErrPending {
					t.Fatal("round replay")
				}
			}
		})
	}
}

func TestAuthenticatedLabNoAmbientProvider(t *testing.T) {
	f, g := syntheticLab(t, "")
	s := operatorScope{f.s}
	bad := func(p labPins, a labAssignment) {
		t.Helper()
		if a.id(p) != [32]byte{} {
			t.Fatal("accepted unbound identity")
		}
	}
	for i := range fixturePins() {
		p := fixturePins()
		p[i] = [32]byte{}
		bad(p, g.Assignment)
		p[i] = p[(i+1)%len(p)]
		bad(p, g.Assignment)
	}
	for _, change := range []func(*labAssignment){
		func(a *labAssignment) { a.Until = time.Now().UTC() },
		func(a *labAssignment) { a.Until = time.Now().Add(time.Hour).UTC() },
		func(a *labAssignment) { a.Containment = a.Launch },
		func(a *labAssignment) { a.Generation.Owner.Epoch = [32]byte{} },
		func(a *labAssignment) { a.Generation.Ends[0].Device = vethNode{} },
		func(a *labAssignment) { a.Prepared.Receipt.Revision += 2 },
	} {
		a := g.Assignment
		change(&a)
		bad(fixturePins(), a)
	}
	if h, e := s.runLab(t.Context(), g.Assignment, fixturePins(), labPort{}); h != [32]byte{} || e != ErrNoLabProvider {
		t.Fatal("no provider admitted", e)
	}
	p := g.port(f, supervisorWithdraw)
	path := (supervisorInputs{catalog: f.s}).privateVault().dir
	check(t, os.Rename(path, path+"-old"))
	check(t, os.Mkdir(path, 0700))
	if h, e := s.runLab(t.Context(), g.Assignment, fixturePins(), p); h != [32]byte{} || e != ErrChanged {
		t.Fatal("unnoticed vault replacement", e)
	}
	check(t, os.WriteFile(filepath.Join(f.s.dir, vethCreatePendingName), []byte("retained"), 0600))
	if _, e := s.prepareLab(t.Context(), f.target.Intent.Approved); e != ErrPending {
		t.Fatal("veth pending bypassed", e)
	}
}

func TestLabPrepareReadOnly(t *testing.T) {
	f, g := syntheticLab(t, "")
	scope, r := operatorScope{f.s}, f.target.Intent.Approved
	for _, change := range []func(*Receipt){
		func(r *Receipt) { r.Phase = Withdrawn }, func(r *Receipt) { r.Revision += 2 },
		func(r *Receipt) { r.Digest[7]++ }, func(r *Receipt) { r.ID = strings.Repeat("1", 32) },
	} {
		copy := r
		change(&copy)
		if x, err := scope.prepareLab(t.Context(), copy); err == nil || x != (labPreparation{}) {
			t.Fatal("substituted receipt")
		}
	}
	for _, store := range []storage{f.s, (supervisorInputs{catalog: f.s}).privateVault()} {
		d, err := store.lock()
		check(t, err)
		if _, err := scope.prepareLab(t.Context(), r); err != ErrBusy {
			t.Fatal("ignored busy store", err)
		}
		d.close()
	}
	got, err := scope.prepareLab(t.Context(), r)
	if err != nil || got != g.Assignment.Prepared {
		t.Fatal("preparation changed either directory", err)
	}
}

func TestLabExpiryAndSingleBinding(t *testing.T) {
	f, g := syntheticLab(t, "")
	a, p := g.Assignment, fixturePins()
	a.Until = time.Now().Add(10 * time.Second).UTC()
	short := g
	short.Assignment = a
	in, err := a.controller(t.Context(), p, short.port(f, controllerInsert), f.target, a.id(p), f.s)
	check(t, err)
	l, err := in.acquire(t.Context(), f.target)
	if err != ErrLease || l.release != nil {
		t.Fatal("not enough time to protect an attempt")
	}
	if _, e := os.Stat(filepath.Join(filepath.Dir(f.s.dir), "held")); !os.IsNotExist(e) {
		t.Fatal("acquired an expiring lease")
	}
	a = g.Assignment
	g.Fault = "refuse-bind"
	s, err := a.join(t.Context(), p, g.port(f, controllerInsert), controllerInsert, a.id(p))
	check(t, err)
	order, _ := f.wireOrders()
	order.watch.Plan.Epoch = a.Generation.Owner.Epoch
	for range 2 {
		if e := s.bind(t.Context(), order.watch); e != ErrPending || s.watch() != (rollbackWatch{}) {
			t.Fatal("reused refused watch")
		}
	}
}
