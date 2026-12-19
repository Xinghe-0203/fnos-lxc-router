package lxcnic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
)

// Real anonymous custody (dup, fstat, close, exec), but ONLY temporary
// directories and files. Kernel reads and the exclusive birth source are
// synthetic. The ordinary approval, marker, ACK and vethChecks run as-is.
type custodyLab struct {
	*ownedVethLab
	vault                              vethVault
	src                                nativeVethFiles
	offer                              vethBirthOffer
	work                               vethOwnerWork
	probes                             vethOwnerReads
	current                            vethOwner
	reviews, reads, proposals, signals int
}

func newCustodyLab(t *testing.T) *custodyLab {
	t.Helper()
	l := &custodyLab{ownedVethLab: newOwnedVethLab(t)}
	makePin := func(dir bool) (*os.File, vethNode) {
		var f *os.File
		var err error
		if dir {
			name, e := os.MkdirTemp(t.TempDir(), "pin")
			check(t, e)
			f, err = os.Open(name)
		} else {
			f, err = os.CreateTemp(t.TempDir(), "pin")
		}
		check(t, err)
		t.Cleanup(func() { _ = f.Close() })
		st, err := f.Stat()
		check(t, err)
		s := st.Sys().(*syscall.Stat_t)
		return f, vethNode{uint64(s.Dev), s.Ino}
	}
	p := &l.plan
	l.src.init, p.Init = makePin(true)
	l.src.root, p.Root = makePin(true)
	for i := range p.Ends {
		l.src.ends[i].namespace, p.Ends[i].NS = makePin(false)
		l.src.ends[i].route, p.Ends[i].Route = makePin(false)
	}
	k := &p.Owner.Target.Link
	k.HostNS, k.PeerNS = p.Ends[0].NS.Ino, p.Ends[1].NS.Ino
	k.HostLinkNS, k.PeerLinkNS, k.Switch.NetNS = k.PeerNS, k.HostNS, k.HostNS
	l.current = p.Owner
	l.src.current = func(context.Context) (vethOwner, error) { return l.current, nil }
	l.src.bound = vethGeneration{p.Owner, p.Init, p.Root, p.Ends}
	l.offer.Generation = l.src.bound
	for i := range p.Ends {
		l.offer.Devices[i], l.offer.Generation.Ends[i].Device = makePin(true)
	}
	t.Cleanup(func() {
		// Fixture-process teardown ONLY; never retire a production hold.
		if round := l.vault.active.Load(); round != nil {
			round.files.discardCopies()
		}
	})
	l.work.review = func(ctx context.Context, r vethCreateReview) (vethCreateConsent, error) {
		l.reviews++
		if r.Plan != l.plan || r.Challenge == [32]byte{} || ctx.Err() != nil {
			t.Fatal("incorrect review")
		}
		l.review = r
		return vethCreateConsent{r.Challenge, true}, nil
	}
	l.work.witness = func(ctx context.Context, r vethCreateReview, nonce [32]byte) (vethVacancyWitness, error) {
		l.locked(t, ctx, r)
		return vethVacancyWitness{r, nonce, true, true, true}, nil
	}
	l.work.exchange = func(ctx context.Context, v vethVacant, b []byte, take takeVethBirth) (int, vethAnswer, vethHandoff, error) {
		n, a, err := l.creator.exchange(ctx, v, b)
		check(t, err)
		if v.GuestFD != uint32(l.vault.active.Load().files.ends[1].namespace.Fd()) {
			t.Fatal("request did not use the retained guest fd")
		}
		l.offer.Hold = l.marker(t).Digest
		if l.vault.retainedPins(l.offer.Hold) != 0 {
			t.Fatal("unsealed custody became visible")
		}
		ticket, err := take(l.offer)
		return n, a, ticket, err
	}
	l.work.recordProposal = func(ctx context.Context, out vethCleanupProposal) error {
		l.locked(t, ctx, l.review)
		if out.Plan != l.plan || out.Birth.Generation != l.offer.Generation || out.Birth.Receipt.Hold != l.marker(t).Digest ||
			out.Birth.Receipt.Ack == [32]byte{} || out.Birth.PeerIDs != l.plan.PeerIDs || l.reads != 2 {
			t.Fatal("unverified proposal")
		}
		l.proposals++
		return nil
	}
	l.work.contain = func(ctx context.Context, r vethCreateReview) error {
		l.signals++
		return l.creator.contain(ctx, r)
	}
	l.probes.before = func(f nativeVethFiles, _ context.Context, plan vethCreatePlan) (uint32, error) {
		if !f.pinsIntact(false) || plan != l.plan || f.bound != l.src.bound {
			t.Fatal("wrong pre-birth custody")
		}
		return 2321, nil
	}
	l.probes.device = func(f *os.File, n vethNode, _ vethExpected) bool {
		return vethHeld(f, os.ModeDir, 0) == n
	}
	l.probes.detached = func(f nativeVethFiles, ctx context.Context, p vethCreatePlan) ([32]byte, error) {
		l.reads++
		l.locked(t, ctx, l.review)
		if !f.pinsIntact(true) || f.bound != l.offer.Generation {
			t.Fatal("lost birth pins")
		}
		fixture := vethFixture(t)
		fixture.target = p.Owner.Target
		c := fixture.checks
		c.bound = f.bound
		c.generation = func(context.Context) (vethGeneration, error) { return f.bound, nil }
		c.query = func(_ context.Context, q vethQuery, ns vethNode) (vethAnswer, error) {
			if ns != p.Ends[q.side].NS {
				t.Fatal("wrong namespace")
			}
			if q.index == 0 {
				return vethFrame(q, 88, vethNSFixture(p.PeerIDs[q.side])), nil
			}
			e := p.Owner.Target.Link.vethEnds()[q.side]
			return vethFrame(q, 16, vethEndpointFixture(e, p.PeerIDs[q.side])), nil
		}
		return c.matchBirth(ctx, p)
	}
	return l
}

func (l *custodyLab) run(ctx context.Context) ([32]byte, error) {
	return l.vault.run(ctx, l.s, l.plan, l.src, l.work, l.probes)
}

// Count only descriptors matching the eight private test inodes. Detect a
// partial-dup leak even when an error didn't return the provisional files.
func custodyCounts(t *testing.T, nodes [8]vethNode) (out [8]int) {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	check(t, err)
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		check(t, err)
		var st syscall.Stat_t
		if fd < 3 || syscall.Fstat(fd, &st) != nil {
			continue
		}
		for i, node := range nodes {
			if node == (vethNode{uint64(st.Dev), st.Ino}) {
				out[i]++
			}
		}
	}
	return out
}

const custodyExecKey = "FNOS_TEST_VETH_CUSTODY_INODES"

func TestVethOwnerExecChild(t *testing.T) {
	if os.Getenv(custodyExecKey) != "check" {
		return
	}
	var request custodyControllerRequest
	check(t, json.NewDecoder(os.Stdin).Decode(&request))
	if request.Proposal == [32]byte{} {
		t.Fatal("missing proposal")
	}
	if counts := custodyCounts(t, request.Originals); counts != [8]int{} {
		t.Fatal("controller inherited pins", counts)
	}
	os.Exit(87) // no defers or cooperative return to the independent owner
}

func TestVethOwnerCopiesSurviveClosedOriginalsAndReplacement(t *testing.T) {
	l := newCustodyLab(t)
	ids := l.offer.Generation.custodyIDs()
	review := l.work.review
	l.work.review = func(ctx context.Context, r vethCreateReview) (vethCreateConsent, error) {
		for i, src := range l.src.custodySlots() {
			if i < 6 {
				check(t, (*src).Close())
			}
		}
		return review(ctx, r)
	}
	send := l.work.exchange
	l.work.exchange = func(ctx context.Context, v vethVacant, b []byte, take takeVethBirth) (int, vethAnswer, vethHandoff, error) {
		n, a, ticket, err := send(ctx, v, b, take)
		check(t, err)
		for _, file := range l.offer.Devices {
			check(t, file.Close())
			// A different directory at the old path must not become a pin.
			check(t, os.Rename(file.Name(), file.Name()+".old"))
			check(t, os.Mkdir(file.Name(), 0700))
		}
		return n, a, ticket, nil
	}
	archive := l.work.recordProposal
	l.work.recordProposal = func(ctx context.Context, p vethCleanupProposal) error {
		if got := custodyCounts(t, ids); got != [8]int{2, 2, 2, 2, 2, 2, 2, 2} {
			t.Fatal("missing temporary loan or original custody", got)
		}
		return archive(ctx, p)
	}
	got, err := l.run(t.Context())
	runtime.GC()
	held := l.vault.active.Load()
	if err != ErrPending || got == [32]byte{} || l.reads != 3 || l.proposals != 1 || l.signals != 1 ||
		held == nil || held.files.current != nil || !held.files.pinsIntact(true) || held.receipt.Hold != l.marker(t).Digest {
		t.Fatalf("lost held round %v reads=%d", err, l.reads)
	}
	if l.vault.retainedPins(held.receipt.Hold) != 8 || l.vault.retainedPins(l.plan.Watch) != 0 {
		t.Fatal("not scoped to sealed receipt")
	}
	if _, err := l.run(t.Context()); err != ErrBusy || l.reviews != 1 {
		t.Fatal("vault offered a second exchange")
	}
	l.assertFenced(t)
}

func TestVethOwnerRejectedOrPartialAdmissionDoesNotLeak(t *testing.T) {
	for _, fault := range []string{"invalid-root", "aliased-pin", "last-fd", "stale-owner", "review", "canceled", "replayed-witness", "native"} {
		t.Run(fault, func(t *testing.T) {
			l := newCustodyLab(t)
			ids := l.offer.Generation.custodyIDs()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch fault {
			case "invalid-root":
				l.src.root = nil
			case "aliased-pin":
				l.src.ends[0].route = l.src.init
				l.plan.Ends[0].Route = l.plan.Init
				l.src.bound.Ends = l.plan.Ends
			case "last-fd":
				l.src.ends[1].route = l.src.root
			case "stale-owner":
				l.current.Born++
			case "review":
				l.work.review = func(context.Context, vethCreateReview) (vethCreateConsent, error) {
					return vethCreateConsent{}, ErrReview
				}
			case "canceled":
				l.work.review = func(context.Context, vethCreateReview) (vethCreateConsent, error) {
					cancel()
					return vethCreateConsent{}, nil
				}
			case "replayed-witness":
				previous := vethVacancyWitness{}
				l.work.witness = func(_ context.Context, r vethCreateReview, n [32]byte) (vethVacancyWitness, error) {
					if previous.Nonce == [32]byte{} {
						previous = vethVacancyWitness{r, n, true, true, true}
					}
					return previous, nil
				}
			}
			var proof [32]byte
			var err error
			if fault == "native" {
				// Real fixed reader rejects temporary files before any I/O
				// to a namespace, device or network.
				proof, err = holdNativeVeth(ctx, l.s, l.plan, l.src, l.work)
			} else {
				proof, err = l.run(ctx)
			}
			if err == nil || proof != [32]byte{} || l.vault.active.Load() != nil || nativeVethVault.active.Load() != nil || len(l.request) != 0 {
				t.Fatal("released uncertainty or leaked pre-dispatch owner", err)
			}
			if got := custodyCounts(t, ids); got != [8]int{1, 1, 1, 1, 1, 1, 1, 1} {
				t.Fatal("borrowed originals changed or duplicates leaked", got)
			}
			if fault == "replayed-witness" {
				l.assertFenced(t)
			}
		})
	}
}

func TestVethOwnerUncertainExchangeKeepsExactHold(t *testing.T) {
	for _, fault := range []string{"ack-only", "wrong-ticket", "wrong-wire", "wrong-hold", "wrong-init", "bad-second", "wrong-role", "alias", "swapped", "role", "canceled-before", "canceled-during", "lost-ack", "nak", "double", "revoked", "contain-failure", "contain-drift", "panic"} {
		t.Run(fault, func(t *testing.T) {
			l := newCustodyLab(t)
			ids := l.offer.Generation.custodyIDs()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var late takeVethBirth
			born := false
			l.work.exchange = func(ctx context.Context, v vethVacant, b []byte, take takeVethBirth) (int, vethAnswer, vethHandoff, error) {
				n, a, err := l.creator.exchange(ctx, v, b)
				check(t, err)
				l.offer.Hold = l.marker(t).Digest
				in := l.offer
				late = take
				switch fault {
				case "ack-only":
					return n, a, vethHandoff{}, nil
				case "wrong-hold":
					in.Hold[3]++
				case "wrong-init":
					in.Generation.Owner.Born++
				case "bad-second":
					in.Devices[1] = nil
				case "wrong-role":
					in.Devices[1] = l.src.ends[1].route
					in.Generation.Ends[1].Device = l.plan.Ends[1].Route
				case "alias":
					in.Devices[1] = in.Devices[0]
					in.Generation.Ends[1].Device = in.Generation.Ends[0].Device
				case "swapped":
					in.Devices[0], in.Devices[1] = in.Devices[1], in.Devices[0]
				case "role":
					in.Devices[1] = l.src.root
					in.Generation.Ends[1].Device = l.plan.Root
				case "canceled-before":
					cancel()
				default:
					born = true
				}
				ticket, err := take(in)
				if (err == nil) != (born && fault != "canceled-during") {
					t.Fatal("wrong transfer acknowledgment", err)
				}
				switch fault {
				case "lost-ack":
					return n, vethAnswer{}, ticket, io.ErrUnexpectedEOF
				case "wrong-ticket":
					ticket[3] ^= 1
				case "wrong-wire":
					b[8] ^= 1
					return n, ownedVethAck(b, v.HostPort), ticket, nil
				case "nak":
					a.raw[16] = 1
				case "double":
					if _, err := take(in); err != ErrPending {
						t.Fatal("repeat accepted")
					}
				case "revoked":
					l.current.Epoch[0]++
				case "panic":
					panic("controller failure")
				}
				return n, a, ticket, nil // even a valid ACK must not rescue a failed offer
			}
			if fault == "canceled-during" {
				device := l.probes.device
				l.probes.device = func(f *os.File, n vethNode, e vethExpected) bool {
					cancel()
					return device(f, n, e)
				}
			}
			contain := l.work.contain
			l.work.contain = func(ctx context.Context, r vethCreateReview) error {
				check(t, contain(ctx, r))
				if fault == "contain-failure" {
					return io.ErrUnexpectedEOF
				}
				if fault == "contain-drift" {
					l.current.PID++
				}
				return nil
			}
			if fault == "panic" {
				func() {
					defer func() {
						if recover() != "controller failure" {
							t.Fatal("expected panic")
						}
					}()
					_, _ = l.run(ctx)
				}()
			} else if got, e := l.run(ctx); got != [32]byte{} || e != ErrPending {
				t.Fatal("uncertain handoff published evidence", e)
			}
			held := l.vault.active.Load()
			if late == nil {
				t.Fatal("missing dispatch")
			}
			if ticket, err := late(l.offer); ticket != (vethHandoff{}) || err != ErrPending || held == nil || held.receipt.Hold != l.marker(t).Digest || !held.files.pinsIntact(born) || l.signals != 1 {
				t.Fatal("lost or altered custody after exchange")
			}
			expect := [8]int{2, 2, 2, 2, 2, 2, 1, 1}
			if born {
				expect[6], expect[7] = 2, 2
			}
			if got := l.vault.retainedPins(held.receipt.Hold); (born && got != 8) || (!born && got != 6) {
				t.Fatal("wrong retained count", got)
			}
			if got := custodyCounts(t, ids); got != expect {
				t.Fatal("partial leak or dropped original", got, expect)
			}
			if fault != "contain-failure" && fault != "contain-drift" && l.proposals != 0 {
				t.Fatal("unverified proposal")
			}
			l.assertFenced(t)
		})
	}
}

func TestVethOwnerNoConcurrentAcquisitionOrDoubleOffer(t *testing.T) {
	l := newCustodyLab(t)
	l.work.exchange = func(ctx context.Context, v vethVacant, b []byte, take takeVethBirth) (int, vethAnswer, vethHandoff, error) {
		n, a, err := l.creator.exchange(ctx, v, b)
		check(t, err)
		in := l.offer
		in.Hold = l.marker(t).Digest
		var accepted atomic.Int32
		var echoed vethHandoff
		var wg sync.WaitGroup
		for range 12 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if l.vault.retainedPins(in.Hold) != 0 {
					t.Error("unsealed custody counted")
				}
				if _, err := l.run(ctx); err != ErrBusy {
					t.Error("reentrant vault", err)
				}
				if ticket, err := take(in); err == nil {
					if accepted.Add(1) == 1 {
						echoed = ticket
					}
				}
			}()
		}
		wg.Wait()
		if accepted.Load() != 1 {
			t.Fatal("wrong number of successful duplications")
		}
		return n, a, echoed, nil
	}
	if got, err := l.run(t.Context()); err != ErrPending || got != [32]byte{} || l.proposals != 0 || !l.vault.active.Load().files.pinsIntact(true) {
		t.Fatal("concurrent replay accepted", err)
	}
}

func TestVethOwnerCannotSubstituteStableNewPeerIDs(t *testing.T) {
	for i := range 2 {
		l := vethFixture(t)
		g := l.checks.bound
		p := vethCreatePlan{Owner: g.Owner, Init: g.Init, Root: g.Root, Ends: g.Ends, PeerIDs: l.ids}
		for side := range p.Ends {
			p.Ends[side].Device = vethNode{}
		}
		l.ids[i]++
		got, err := l.checks.matchBirth(t.Context(), p)
		if got != [32]byte{} || err == nil || l.queries != i+1 {
			t.Fatal("wrong peer mapping reached GETLINK", got, err, l.queries)
		}
	}
}

type custodyControllerRequest struct {
	Proposal  [32]byte
	Originals [8]vethNode
}

func TestVethOwnerWithholdsEvidenceOnAbruptControllerExit(t *testing.T) {
	l := newCustodyLab(t)
	ids := l.offer.Generation.custodyIDs()
	var sent bool
	l.work.recordProposal = func(ctx context.Context, p vethCleanupProposal) error {
		exe, err := os.Executable()
		check(t, err)
		b, err := json.Marshal(custodyControllerRequest{digest(p), ids})
		check(t, err)
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestVethOwnerExecChild$")
		cmd.Env = []string{custodyExecKey + "=check"}
		cmd.Stdin = bytes.NewReader(b)
		var died *exec.ExitError
		out, err := cmd.CombinedOutput()
		if !errors.As(err, &died) || died.ExitCode() != 87 || len(out) != 0 {
			t.Fatalf("unexpected controller status %v %s", err, out)
		}
		sent = true
		return io.ErrUnexpectedEOF // no confirmation, even after a real Wait
	}
	got, err := l.run(t.Context())
	held := l.vault.active.Load()
	if err != ErrPending || got != [32]byte{} || !sent || l.signals != 1 || l.reads != 2 || held == nil || !held.files.pinsIntact(true) {
		t.Fatal("loss of control did not suppress evidence or dropped pins", err)
	}
	if l.vault.retainedPins(held.receipt.Hold) != 8 {
		t.Fatal("untracked custody")
	}
	check(t, held.files.ends[1].device.Close()) // deliberate fixture-only fault
	if l.vault.retainedPins(held.receipt.Hold) != 0 {
		t.Fatal("partially lost hold reported intact")
	}
	l.assertFenced(t)
}

func TestVethOwnerConcurrentSourceCloseNeverSubstitutesFD(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	for range 16 {
		src, err := os.Open(first)
		check(t, err)
		want := vethHeld(src, os.ModeDir, 0)
		closed := make(chan error, 1)
		go func() {
			err := src.Close()
			// Encourage numeric reuse, never dup2 or close a raw fd.
			replacement, e := os.Open(second)
			if e == nil {
				e = replacement.Close()
			}
			closed <- errors.Join(err, e)
		}()
		dup := copyVethPin(src, want)
		check(t, <-closed)
		if dup != nil {
			if !ownsVethPin(dup, want) {
				t.Fatal("wrong duplicate after concurrent close")
			}
			check(t, dup.Close())
		}
	}
}
