package lxcnic

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"math"
	"os"
	"syscall"
	"testing"
	"time"
)

// Synthetic identity/approval fixtures below exercise the policy only.
// They never create an admitted link or change the production trust set.
func demoCustody(t *testing.T) (custodyApproval, custodyWorker, VethCustodyQuestion) {
	t.Helper()
	_, g := syntheticLab(t, "ordinary")
	a := g.Assignment
	a.Transfer = vethOVSRef{Ledger: switchFile{Device: 777, Inode: 1}, Entry: switchFile{Device: 777, Inode: 2}, Digest: [32]byte{73}}
	peer := func(n byte) CustodyPeer {
		return CustodyPeer{
			Cred: syscall.Ucred{Pid: 7210 + int32(n)}, Born: 17, Device: 772, Inode: uint64(n), Changed: syscall.Timespec{Sec: 130}, SHA256: [32]byte{n}}
	}
	r := custodyApproval{a, fixturePins(), a.id(fixturePins()), [2]CustodyPeer{peer(1), peer(2)}}
	w := custodyWorker{supervisorWithdraw, peer(3)}
	q := VethCustodyQuestion{r.Round, [32]byte{87}, a.Transfer.Digest, digest(a.Generation), uint8(w.Role), int(w.Process.Cred.Pid), a.Until}
	if !r.matches(w, q) {
		t.Fatal("bad synthetic approval")
	}
	return r, w, q
}

func TestCustodyFrameExactAndSigned(t *testing.T) {
	a, w, q := demoCustody(t)
	for _, role := range []writeRole{controllerInsert, supervisorWithdraw} {
		q.Role, w.Role = uint8(role), role
		raw, err := q.MarshalBinary()
		check(t, err)
		if len(raw) != 149 || string(raw[:8]) != "FVR-CQ01" || raw[8] != uint8(role) ||
			int(binary.BigEndian.Uint32(raw[9:13])) != q.PID || binary.BigEndian.Uint64(raw[13:21]) != uint64(q.Until.UnixNano()) ||
			!bytes.Equal(raw[21:53], q.Round[:]) || !bytes.Equal(raw[53:85], q.Nonce[:]) ||
			!bytes.Equal(raw[85:117], q.Transfer[:]) || !bytes.Equal(raw[117:], q.Generation[:]) {
			t.Fatal("changed custody framing")
		}
		got, err := DecodeVethCustodyQuestion(raw)
		check(t, err)
		if got != q || !a.matches(w, got) || got.SignatureInput() != q.SignatureInput() {
			t.Fatal("signature domain changed")
		}
		reject := func(b []byte) {
			t.Helper()
			if parsed, e := DecodeVethCustodyQuestion(b); e != ErrPending || parsed != (VethCustodyQuestion{}) {
				t.Fatal("accepted invalid frame")
			}
		}
		for i := 0; i < len(raw); i++ {
			reject(raw[:i])
		}
		reject(append(raw, 0))
		h := q.SignatureInput()
		sig := ed25519.Sign(fixtureKey(labOwner), h[:])
		for i := range raw {
			changed := bytes.Clone(raw)
			changed[i] ^= 1
			x, err := DecodeVethCustodyQuestion(changed)
			if err != nil {
				continue
			}
			next := x.SignatureInput()
			if ed25519.Verify(a.Keys[labOwner][:], next[:], sig) {
				t.Fatalf("unsigned byte %d", i)
			}
			if (i < 53 || i >= 85) && a.matches(w, x) {
				t.Fatalf("non-nonce field %d not checked", i)
			}
		}
	}
}

func TestCustodyFrameBadFields(t *testing.T) {
	_, _, base := demoCustody(t)
	for i, change := range []func(*VethCustodyQuestion){
		func(q *VethCustodyQuestion) { q.Round = [32]byte{} }, func(q *VethCustodyQuestion) { q.Nonce = q.Generation },
		func(q *VethCustodyQuestion) { q.Generation = q.Transfer }, func(q *VethCustodyQuestion) { q.Transfer = [32]byte{} },
		func(q *VethCustodyQuestion) { q.PID = 1 }, func(q *VethCustodyQuestion) { q.PID = -1 },
		func(q *VethCustodyQuestion) { q.Role = 0 }, func(q *VethCustodyQuestion) { q.Role = 3 },
		func(q *VethCustodyQuestion) { q.Until = time.Now().UTC() }, func(q *VethCustodyQuestion) { q.Until = time.Now().Add(3 * time.Minute).UTC() },
		func(q *VethCustodyQuestion) { q.Until = q.Until.In(time.FixedZone("offset", 0)) },
	} {
		q := base
		change(&q)
		if b, err := q.MarshalBinary(); err != ErrPending || b != nil {
			t.Fatalf("accepted invalid field %d", i)
		}
	}
	raw, err := base.MarshalBinary()
	check(t, err)
	binary.BigEndian.PutUint32(raw[9:], math.MaxUint32)
	if _, err := DecodeVethCustodyQuestion(raw); err == nil {
		t.Fatal("oversized PID")
	}
}

func TestCustodyIndependentAuthorities(t *testing.T) {
	a, w, q := demoCustody(t)
	for i, change := range []func(*custodyApproval){
		func(x *custodyApproval) { x.Round[0]++ }, func(x *custodyApproval) { x.Keys[labGuardian] = x.Keys[labOwner]; x.Round = x.Assignment.id(x.Keys) },
		func(x *custodyApproval) { x.Authorities[1].Cred.Pid = x.Authorities[0].Cred.Pid },
		func(x *custodyApproval) { x.Authorities[0].Cred.Pid = w.Process.Cred.Pid },
		func(x *custodyApproval) { x.Authorities[0].Cred.Pid = x.Assignment.Generation.Owner.PID },
		func(x *custodyApproval) {
			x.Authorities[0].Cred.Pid = x.Assignment.Generation.Owner.Target.Link.Switch.PID
		},
		func(x *custodyApproval) { x.Authorities[0].Born = 0 },
		func(x *custodyApproval) { x.Authorities[0].Cred.Uid = 1 }, func(x *custodyApproval) { x.Authorities[1].Cred.Gid = 1 },
		func(x *custodyApproval) { x.Authorities[0].SHA256 = w.Process.SHA256 },
		func(x *custodyApproval) { x.Authorities[1].SHA256 = x.Authorities[0].SHA256 },
		func(x *custodyApproval) {
			x.Authorities[1].Inode = x.Authorities[0].Inode
			x.Authorities[1].Changed.Sec++
		},
		func(x *custodyApproval) { x.Authorities[1].Changed.Nsec = 1e9 },
	} {
		b := a
		change(&b)
		if b.permits(w) || b.matches(w, q) {
			t.Fatalf("accepted conflated identity %d", i)
		}
	}
	var nilLink *CustodyLink
	if nilLink.Current() || nilLink.Answer(t.Context(), nil) != ErrPending || nilLink.Peer() != (CustodyPeer{}) {
		t.Fatal("unprovisioned authority")
	}
	if l, e := NewCustodyLink(nil, w.Process); e != ErrPending || l != nil {
		t.Fatal("nil channel")
	}
	for _, callback := range []bool{false, true} {
		c := &custodyClient{approval: a, worker: w}
		c.worker.Process.Cred.Pid = int32(os.Getpid())
		c.worker.Process.Born = 0 // reject before any process lookup
		p := labPort{native: c}
		if callback {
			p.custody = func(context.Context, VethCustodyQuestion) ([2][64]byte, error) {
				t.Fatal("attempted fallback")
				return [2][64]byte{}, nil
			}
		}
		if p.bindCustody(a.Assignment, a.Keys, w.Role, a.Round) != ErrNoLabProvider {
			t.Fatal("accepted unprovisioned channels")
		}
	}
}

func TestCustodyPacketSender(t *testing.T) {
	cred := syscall.Ucred{Pid: 234}
	good := syscall.UnixCredentials(&cred)
	if !custodySender(good, 0, cred) || !custodySender(good, syscall.MSG_CMSG_CLOEXEC, cred) {
		t.Fatal("bad credentials")
	}
	for _, bad := range []int{syscall.MSG_TRUNC, syscall.MSG_CTRUNC, syscall.MSG_OOB, syscall.MSG_PEEK} {
		if custodySender(good, bad, cred) {
			t.Fatal("ignored datagram flags")
		}
	}
	for _, b := range [][]byte{nil, good[:len(good)-1], append(bytes.Clone(good), 0), append(bytes.Clone(good), good...),
		syscall.UnixCredentials(&syscall.Ucred{Pid: 235}), syscall.UnixCredentials(&syscall.Ucred{Pid: 234, Uid: 4}),
		syscall.UnixCredentials(&syscall.Ucred{Pid: 234, Gid: 1})} {
		if custodySender(b, 0, cred) {
			t.Fatal("bad ancillary accepted")
		}
	}
	r, w, err := os.Pipe()
	check(t, err)
	defer r.Close()
	defer w.Close()
	fd, _, e := syscall.Syscall(syscall.SYS_FCNTL, r.Fd(), syscall.F_DUPFD_CLOEXEC, 3)
	if e != 0 {
		t.Fatal(e)
	}
	if custodySender(syscall.UnixRights(int(fd)), 0, cred) {
		t.Fatal("accepted descriptor")
	}
	var st syscall.Stat_t
	if syscall.Fstat(int(fd), &st) != syscall.EBADF {
		t.Fatal("orphan descriptor")
	}
}

func TestCustodyOwnerInitialAndClaimed(t *testing.T) {
	a, w, q := demoCustody(t)
	s := &custodyOwner{approval: a, seen: make(custodyNonces), offer: vethTransferOffer{Ref: a.Assignment.Transfer}, supervisor: &CustodyLink{&custodyConnection{peer: w.Process}}}
	state := vethOVSState{Directory: s.offer.Ref.Ledger}
	child := w
	child.Role = controllerInsert
	if !s.claimed(state, w) || s.claimed(state, child) {
		t.Fatal("initial claim not supervisor-only")
	}
	if !s.seen.take(q.Nonce) || s.seen.take(q.Nonce) || s.claimed(state, w) {
		t.Fatal("accepted replay")
	}
	state.Claim = vethOVSClaim{vethOVSClaimSchema, q.Transfer, q.Round, q.Generation, w.Process.Cred.Pid, w.Process.Born, q.Until}
	state.ClaimEntry = switchFile{Device: 777, Inode: 3}
	if !s.claimed(state, w) || !s.claimed(state, child) {
		t.Fatal("valid claim rejected")
	}
	replaced := state
	replaced.ClaimEntry.Changed.Sec++
	if s.claimed(replaced, w) {
		t.Fatal("replaced same-content claim")
	}
	state.Claim.Born++
	if s.claimed(state, w) {
		t.Fatal("replaced supervisor generation")
	}
	for i := 1; i < 4096; i++ {
		var nonce [32]byte
		binary.BigEndian.PutUint32(nonce[:], uint32(i))
		if !s.seen.take(nonce) {
			t.Fatal("fresh nonce rejected")
		}
	}
	if s.seen.take([32]byte{98}) || len(s.seen) != 4096 {
		t.Fatal("unbounded replay window")
	}
}

func TestCustodyOwnerScopeExpiresWithOriginalOffer(t *testing.T) {
	l := newCustodyLab(t)
	check(t, os.Mkdir((supervisorInputs{catalog: l.s}).privateVault().dir, 0700))
	check(t, os.Mkdir(vethOVSLedger(l.s).dir, 0700))
	l.work.contain = func(context.Context, vethCreateReview) error { l.signals++; return nil }
	var retained vethTransferOffer
	l.work.offerOVS = func(ctx context.Context, o vethTransferOffer) {
		retained = o
		a := custodyApproval{Assignment: labAssignment{Prepared: o.Prepared, Generation: o.Generation, Containment: o.Guard, Until: o.Until, Transfer: o.Ref}}
		if !a.agrees(o) || !o.Current(ctx) {
			t.Fatal("mismatched original custody")
		}
		changed := o
		changed.Guard[0]++
		if a.agrees(changed) {
			t.Fatal("changed containment")
		}
		var outside custodyRead
		ok := o.guarded.use(ctx, func(call context.Context, read custodyRead) bool {
			outside = read
			if o.Current(call) {
				t.Fatal("re-entered owner lock")
			}
			state, valid := read()
			if !valid || state.Seal.Generation != digest(o.Generation) {
				t.Fatal("failed readback")
			}
			l.current.Epoch[0] ^= 1
			_, stale := read()
			l.current.Epoch[0] ^= 1
			return !stale
		})
		if _, current := outside(); current {
			t.Fatal("owner read escaped lock")
		}
		if !ok || !o.Current(ctx) {
			t.Fatal("lost owner lock or accepted stale identity")
		}
		if owner, e := o.newResponder(ctx, a, CustodyPeer{}, nil, nil); e != ErrPending || owner != nil {
			t.Fatal("empty responder")
		}
	}
	if h, e := l.run(t.Context()); h != [32]byte{} || e != ErrPending || retained.guarded == nil || l.signals != 1 {
		t.Fatal("missing original transfer")
	}
	if retained.Current(t.Context()) || retained.guarded.use(t.Context(), func(context.Context, custodyRead) bool { t.Fatal("stale guard ran"); return true }) {
		t.Fatal("expired owner answered")
	}
}
