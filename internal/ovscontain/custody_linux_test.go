package ovscontain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"fnos-router/internal/lxcnic"
)

// No socket, authority, host process or live netfilter operations. These
// are synthetic worker identities, synthetic kernel replies and an actual
// temporary private nonce ledger. All key material is test-only.
type guardianFixture struct {
	g         *guard
	m         *model
	snapshot  custodySnapshot
	key       ed25519.PrivateKey
	dir       *os.File
	authority *custodyAuthority
	worker    lxcnic.CustodyPeer
	links     [2]*lxcnic.CustodyLink
}

func guardFixture(t *testing.T) *guardianFixture {
	t.Helper()
	g, m := fixture(t)
	path, err := os.MkdirTemp(t.TempDir(), "private-")
	if err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	info, err := d.Stat()
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	actor := func(i byte) lxcnic.CustodyPeer {
		return lxcnic.CustodyPeer{Cred: syscall.Ucred{Pid: int32(os.Getpid()) + int32(i)}, Born: 10 + uint64(i),
			Device: 11, Inode: 100 + uint64(i), Changed: syscall.Timespec{Sec: 3}, SHA256: [32]byte{10 + i}}
	}
	f := &guardianFixture{g: g, m: m, dir: d, links: [2]*lxcnic.CustodyLink{{}, {}}}
	e := custodyEntry{Round: [32]byte{8}, Transfer: [32]byte{9}, Until: m.p.Until.Add(-time.Second), Plan: m.p,
		Ledger: node{uint64(st.Dev), st.Ino}, Guardian: actor(0), Owner: actor(1), Supervisor: actor(2)}
	for i := range e.Keys {
		pub, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		e.Keys[i] = [32]byte(pub)
		if i == 1 {
			f.key = k
		}
	}
	f.snapshot.Entry = e
	f.worker = e.Supervisor
	f.worker.Cred.Pid++
	f.worker.Born++
	if _, err := g.arm(t.Context(), [32]byte{40}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *guardianFixture) lookup(context.Context) (custodySnapshot, error) { return f.snapshot, nil }

func (f *guardianFixture) bind(t *testing.T) {
	t.Helper()
	a, err := f.g.bindCustody(t.Context(), f.lookup, f.dir, f.key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.close)
	f.authority = a
	// Replace only the OS provenance source, not guard.observe, canonical
	// frame validation, immutable approval comparison, ledger or signing.
	a.identify = func(_ context.Context, l *lxcnic.CustodyLink) (custodyIdentity, error) {
		peer := f.snapshot.Entry.Supervisor
		if l == f.links[0] {
			peer = f.worker
		}
		return custodyIdentity{f.snapshot, peer}, nil
	}
}

func (f *guardianFixture) ask(role, nonce byte) lxcnic.VethCustodyQuestion {
	e := f.snapshot.Entry
	peer := e.Supervisor
	if role == 1 {
		peer = f.worker
	}
	return lxcnic.VethCustodyQuestion{Round: e.Round, Transfer: e.Transfer, Generation: e.Plan.Generation, Until: e.Until,
		PID: int(peer.Cred.Pid), Role: role, Nonce: [32]byte{nonce}}
}

func (f *guardianFixture) ok(t *testing.T, role, nonce byte) {
	t.Helper()
	q := f.ask(role, nonce)
	raw, err := q.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := lxcnic.DecodeVethCustodyQuestion(raw)
	if err != nil || parsed != q {
		t.Fatal("wire mismatch", err)
	}
	before := f.m.calls
	sig, err := f.authority.decide(t.Context(), parsed, f.links[role-1])
	h := q.SignatureInput()
	changed := q
	changed.Nonce[1]++
	other := changed.SignatureInput()
	keys := f.snapshot.Entry.Keys
	if err != nil || !ed25519.Verify(keys[1][:], h[:], sig[:]) || ed25519.Verify(keys[0][:], h[:], sig[:]) ||
		ed25519.Verify(keys[1][:], other[:], sig[:]) || f.m.calls != before+7 || f.m.writes != 1 {
		t.Fatalf("missing independent signature or fresh GETs: %v, calls=%d writes=%d", err, f.m.calls, f.m.writes)
	}
	if _, ok := f.g.seen[h]; !ok {
		t.Fatal("not bound to the actual observed challenge")
	}
}

func rejectDecision(t *testing.T, ctx context.Context, a *custodyAuthority, q lxcnic.VethCustodyQuestion, l *lxcnic.CustodyLink) {
	t.Helper()
	sig, err := a.decide(ctx, q, l)
	if err != errUnwitnessed || sig != [64]byte{} {
		t.Fatal("unexpected signature", err)
	}
}

func TestGuardianCustodyRound(t *testing.T) {
	f := guardFixture(t)
	f.bind(t)
	clear(f.key)                                                          // caller no longer needs its own copy
	rejectDecision(t, t.Context(), f.authority, f.ask(1, 41), f.links[0]) // no early child
	f.ok(t, 2, 42)
	rejectDecision(t, t.Context(), f.authority, f.ask(2, 42), f.links[1])
	rejectDecision(t, t.Context(), f.authority, f.ask(2, 43), &lxcnic.CustodyLink{}) // no reconnect
	f.snapshot.Controller = f.worker
	rejectDecision(t, t.Context(), f.authority, f.ask(1, 42), f.links[0]) // cross-role replay
	f.ok(t, 1, 44)
	f.ok(t, 1, 45)
	f.ok(t, 2, 46)         // supervisor may still use the approval after child exit
	key := f.authority.key // observe retirement before closing the handle
	f.snapshot.Controller.Born++
	rejectDecision(t, t.Context(), f.authority, f.ask(2, 47), f.links[1])
	entries, err := os.ReadDir(f.dir.Name())
	if err != nil || len(entries) != 4 {
		t.Fatal("wrong number of receipts", err, len(entries))
	}
	want := map[[32]byte]bool{}
	for _, q := range []lxcnic.VethCustodyQuestion{f.ask(2, 42), f.ask(1, 44), f.ask(1, 45), f.ask(2, 46)} {
		want[q.SignatureInput()] = true
	}
	for _, v := range entries {
		info, err := v.Info()
		if err != nil || info.Mode() != 0600 || len(v.Name()) != 64 {
			t.Fatal("bad ledger entry")
		}
		raw, err := os.ReadFile(filepath.Join(f.dir.Name(), v.Name()))
		if err != nil || len(raw) != 32 || !want[[32]byte(raw)] {
			t.Fatal("not a challenge digest")
		}
		delete(want, [32]byte(raw))
	}
	if f.authority.key != nil {
		t.Fatal("replaced controller did not retire authority")
	}
	f.authority.close()
	if !bytes.Equal(key, make([]byte, 64)) || !f.g.live || f.m.writes != 1 {
		t.Fatal("retirement changed DROP or retained key")
	}
	rejectDecision(t, t.Context(), f.authority, f.ask(2, 48), f.links[1])
}

func TestGuardianCustodyAdmission(t *testing.T) {
	for _, name := range []string{"unarmed", "closed", "other-round", "expired", "too-long", "not-utc", "empty-transfer", "alias-seal", "empty-key", "shared-key", "truncated-key", "other-key", "bad-seed", "zero-seed", "self-as-owner", "another-guardian", "owner-as-supervisor", "same-image", "same-inode", "unknown-start", "controller-premature", "wrong-ledger", "wide-ledger", "closed-ledger", "nil-lookup", "lookup-failure", "cancelled", "already-bound"} {
		t.Run(name, func(t *testing.T) {
			f := guardFixture(t)
			e := &f.snapshot.Entry
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			lookup := f.lookup
			switch name {
			case "unarmed":
				f.g.used = false
			case "closed":
				f.g.live = false
			case "other-round":
				e.Plan.Fence[1]++
			case "expired":
				e.Until = time.Now().Add(-time.Second).UTC()
			case "too-long":
				e.Until = e.Plan.Until.Add(time.Second)
			case "not-utc":
				e.Until = e.Until.In(time.FixedZone("UTC", 0))
			case "empty-transfer":
				e.Transfer = [32]byte{}
			case "alias-seal":
				e.Round = e.Plan.Generation
			case "empty-key":
				e.Keys[3] = [32]byte{}
			case "shared-key":
				e.Keys[0] = e.Keys[1]
			case "truncated-key":
				f.key = f.key[:32]
			case "other-key":
				f.key[33]++
			case "bad-seed":
				f.key[1]++
			case "zero-seed":
				clear(f.key[:32])
			case "self-as-owner":
				e.Owner.Cred.Pid = e.Guardian.Cred.Pid
			case "another-guardian":
				e.Guardian.Cred.Pid += 40
			case "owner-as-supervisor":
				e.Supervisor = e.Owner
			case "same-image":
				e.Guardian.SHA256 = e.Owner.SHA256
			case "same-inode":
				e.Owner.Inode = e.Supervisor.Inode
			case "unknown-start":
				e.Guardian.Born = 0
			case "controller-premature":
				f.snapshot.Controller = f.worker
			case "wrong-ledger":
				e.Ledger.Inode++
			case "wide-ledger":
				if err := f.dir.Chmod(0755); err != nil {
					t.Fatal(err)
				}
			case "closed-ledger":
				f.dir.Close()
			case "nil-lookup":
				lookup = nil
			case "lookup-failure":
				lookup = func(context.Context) (custodySnapshot, error) { return f.snapshot, errUnwitnessed }
			case "cancelled":
				cancel()
			case "already-bound":
				f.bind(t)
				f.authority.close()
			}
			if a, err := f.g.bindCustody(ctx, lookup, f.dir, f.key); err != errUnwitnessed || a != nil || f.m.calls != 11 {
				t.Fatal("invalid binding accepted", err)
			}
		})
	}
}

func TestGuardianCustodyQuestionScope(t *testing.T) {
	for _, name := range []string{"round", "transfer", "generation", "role", "early-role", "wrong-worker", "caller-pid", "expires", "non-canonical-time", "empty-nonce", "alias-nonce", "cancelled", "stale-readback", "key-changed", "new-child-image", "owner-is-child", "worker-born", "wrong-account", "swapped-endpoint", "past-guard", "capacity", "copy", "missing-source", "no-link"} {
		t.Run(name, func(t *testing.T) {
			f := guardFixture(t)
			f.bind(t)
			a := f.authority
			q := f.ask(2, 58)
			l := f.links[1]
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "round":
				q.Round[0]++
			case "transfer":
				q.Transfer[0]++
			case "generation":
				q.Generation[0]++
			case "role":
				q.Role = 3
			case "early-role":
				q.Role = 1
			case "wrong-worker":
				l = f.links[0]
			case "caller-pid":
				q.PID++
			case "expires":
				q.Until = q.Until.Add(-time.Second)
			case "non-canonical-time":
				q.Until = q.Until.In(time.FixedZone("UTC", 0))
			case "empty-nonce":
				clear(q.Nonce[:])
			case "alias-nonce":
				q.Nonce = q.Round
			case "cancelled":
				cancel()
			case "stale-readback":
				f.m.p.Epoch[1]++
			case "key-changed":
				f.snapshot.Entry.Keys[2][1]++
			case "new-child-image":
				f.snapshot.Controller = f.worker
				f.snapshot.Controller.SHA256[1]++
			case "owner-is-child":
				f.snapshot.Controller = f.snapshot.Entry.Owner
			case "worker-born":
				f.snapshot.Entry.Supervisor.Born++
			case "wrong-account":
				f.snapshot.Entry.Guardian.Cred.Uid = 1
			case "swapped-endpoint":
				f.snapshot.Entry.Plan.Socket.Inode++
			case "past-guard":
				f.g.deadline = time.Now().Add(-time.Second)
			case "capacity":
				for n := range 4095 {
					a.used[[32]byte{byte(n), byte(n >> 8), 22}] = struct{}{}
				}
			case "copy":
				copied := *a
				a = &copied
			case "missing-source":
				a.identify = nil
			case "no-link":
				l = nil
			}
			rejectDecision(t, ctx, a, q, l)
			if f.m.calls != 11 || f.m.writes != 1 {
				t.Fatal("unapproved live read")
			}
			if entries, err := os.ReadDir(f.dir.Name()); err != nil || len(entries) != 0 {
				t.Fatal("unapproved receipt")
			}
		})
	}
}

func TestGuardianCustodyFailureRetainsFence(t *testing.T) {
	for _, name := range []string{"durable-replay", "dir-changed", "closed-dir", "generation", "no-reply", "guardian-drift", "post-signing-drift", "post-cancel", "legacy-challenge", "tampered-key"} {
		t.Run(name, func(t *testing.T) {
			f := guardFixture(t)
			f.bind(t)
			a := f.authority
			q := f.ask(2, 61)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			original := a.identify
			a.identify = func(c context.Context, l *lxcnic.CustodyLink) (custodyIdentity, error) {
				calls++
				v, err := original(c, l)
				if (name == "guardian-drift" && calls == 2) || (name == "post-signing-drift" && calls == 3) {
					v.Entry.Guardian.Born++
				}
				if name == "post-cancel" && calls == 3 {
					cancel()
				}
				return v, err
			}
			switch name {
			case "durable-replay":
				if !a.ledger.consume(ctx, q.Nonce, [32]byte{15}) {
					t.Fatal("failed prior record")
				}
			case "dir-changed":
				if err := f.dir.Chmod(0711); err != nil {
					t.Fatal(err)
				}
			case "closed-dir":
				f.dir.Close()
			case "generation":
				f.m.gen++
			case "no-reply":
				f.m.mutate = func(_ int, _ [][]byte) [][]byte { return nil }
			case "legacy-challenge":
				f.g.seen[q.SignatureInput()] = struct{}{}
			case "tampered-key":
				a.key[1]++
			}
			rejectDecision(t, ctx, a, q, f.links[1])
			if a.key != nil || f.m.writes != 1 {
				t.Fatal("key retained or reinstalled")
			}
			rejectDecision(t, t.Context(), a, f.ask(2, 62), f.links[1])
			if f.m.writes != 1 {
				t.Fatal("rearm")
			}
		})
	}
}

func TestGuardianCustodyBusyDoesNotRace(t *testing.T) {
	f := guardFixture(t)
	f.bind(t)
	a := f.authority
	stop := make(chan struct{})
	busy := make(chan struct{})
	done := make(chan error, 1)
	original := a.identify
	first := true
	a.identify = func(c context.Context, l *lxcnic.CustodyLink) (custodyIdentity, error) {
		if first {
			first = false
			close(busy)
			<-stop
		}
		return original(c, l)
	}
	q := f.ask(2, 69)
	go func() { _, err := a.decide(t.Context(), q, f.links[1]); done <- err }()
	<-busy
	rejectDecision(t, t.Context(), a, q, f.links[1])
	close(stop)
	if err := <-done; err != nil || f.m.calls != 18 {
		t.Fatal("failed first or observed twice", err)
	}
}

func TestGuardianCustodyNoUntrustedLink(t *testing.T) {
	f := guardFixture(t)
	a, err := f.g.bindCustody(t.Context(), f.lookup, f.dir, f.key)
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	if a.answer(t.Context(), nil) == nil || a.answer(t.Context(), f.links[1]) == nil {
		t.Fatal("unexpected channel")
	}
	rejectDecision(t, t.Context(), a, f.ask(2, 60), f.links[1])
	if f.m.calls != 11 || f.m.writes != 1 {
		t.Fatal("unverified peer reached guard")
	}
}

func TestGuardianCustodyParentProof(t *testing.T) {
	raw, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(raw[strings.LastIndex(string(raw), ") ")+2:]))
	n, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	p := lxcnic.CustodyPeer{Cred: syscall.Ucred{Pid: int32(os.Getpid())}, Born: n}
	owner := lxcnic.CustodyPeer{Cred: syscall.Ucred{Pid: int32(os.Getppid())}}
	if !childOf(p, owner) {
		t.Fatal("parent not recognized")
	}
	p.Born++
	if childOf(p, owner) {
		t.Fatal("reused process")
	}
	p.Born--
	owner.Cred.Pid++
	if childOf(p, owner) {
		t.Fatal("changed parent")
	}
}

func TestGuardianControllerLossDoesNotImpersonateOrDisableSupervisor(t *testing.T) {
	f := guardFixture(t)
	f.bind(t)
	f.ok(t, 2, 72)
	f.snapshot.Controller = f.worker
	a := f.authority
	identify := a.identify
	calls := 0
	a.identify = func(ctx context.Context, l *lxcnic.CustodyLink) (custodyIdentity, error) {
		calls++
		if calls == 2 {
			return custodyIdentity{}, errRequesterGone
		}
		return identify(ctx, l)
	}
	rejectDecision(t, t.Context(), a, f.ask(1, 73), f.links[0])
	if !a.childGone || len(a.key) == 0 {
		t.Fatal("wrong scope of revocation")
	}
	rejectDecision(t, t.Context(), a, f.ask(1, 74), f.links[0])
	f.ok(t, 2, 75)
}

func TestGuardianCustodyMonotonicLimitAndReservedNonce(t *testing.T) {
	f := guardFixture(t)
	f.bind(t)
	a := f.authority
	rejectDecision(t, t.Context(), a, f.ask(2, 40), f.links[1]) // arm challenge
	f.ok(t, 2, 76)
	a.deadline = time.Now().Add(-time.Second)
	rejectDecision(t, t.Context(), a, f.ask(2, 77), f.links[1])
	if a.key != nil || f.m.calls != 18 {
		t.Fatal("past monotonic cutoff")
	}
}
