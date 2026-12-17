package lxcnic

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// No socketpair, binding, actual link or production authority. The only
// real descriptors are copies of private temporary files and directories.
func offlineBirth(t *testing.T, l *custodyLab, v vethVacant, wire []byte, hold [32]byte) (*nativeBirthSession, []byte, []byte) {
	t.Helper()
	peer := func(n byte) CustodyPeer {
		return CustodyPeer{Cred: syscall.Ucred{Pid: 6100 + int32(n)}, Born: 30, Device: 222, Inode: uint64(n), Changed: syscall.Timespec{Sec: 88}, SHA256: [32]byte{n}}
	}
	key := fixtureKey(50)
	a := vethBirthAuthority{Plan: l.plan, Owner: peer(1), Source: peer(2)}
	copy(a.Key[:], key.Public().(ed25519.PublicKey))
	s := &nativeBirthSession{auth: a, nonce: [32]byte{30}, fence: &vethCreateFence{digest: hold}}
	b, q := s.request(v, wire)
	ah, wh := digest(a), sha256.Sum256(wire)
	if !bytes.Equal(b, wire) || len(q) != 172 || string(q[:8]) != "FVR-BA01" || !bytes.Equal(q[8:40], ah[:]) ||
		!bytes.Equal(q[40:72], s.nonce[:]) || !bytes.Equal(q[72:104], v.Review.Challenge[:]) ||
		!bytes.Equal(q[104:136], wh[:]) || !bytes.Equal(q[136:168], hold[:]) ||
		binary.BigEndian.Uint32(q[168:]) != v.HostPort {
		t.Fatal("wrong owner, wire, marker or challenge")
	}
	b[0] ^= 1
	if wh != sha256.Sum256(wire) {
		t.Fatal("passed caller-controlled storage to the sender")
	}
	copy(s.armed[:], ed25519.Sign(key, q))
	var ids []byte
	for _, end := range l.offer.Generation.Ends {
		ids = binary.BigEndian.AppendUint64(ids, end.Device.Dev)
		ids = binary.BigEndian.AppendUint64(ids, end.Device.Ino)
	}
	h := sha256.Sum256(q)
	stmt := append(append([]byte("FVR-BP01"), h[:]...), ids...)
	return s, q, append(ids, ed25519.Sign(key, stmt)...)
}

func TestNativeVethBirthOnlyExactPlannedPacket(t *testing.T) {
	l := newCustodyLab(t)
	v := vethVacant{vethCreateReview{l.plan, [32]byte{5}}, 105, 19, true, true}
	wire := wantVethCreate(l.plan.Owner.Target, v.GuestFD, 73)
	hold := digest(vethCreateHold{vethCreateSchema, v.Review, sha256.Sum256(wire)})
	s, q, proof := offlineBirth(t, l, v, wire, hold)
	refuse := func(v vethVacant, b []byte) {
		t.Helper()
		packet, arm := s.request(v, b)
		if packet != nil && ed25519.Verify(s.auth.Key[:], arm, s.armed[:]) {
			t.Fatal("a changed request could spend an existing arm")
		}
	}
	for i := range wire {
		refuse(v, wire[:i])
		x := bytes.Clone(wire)
		x[i] ^= 1
		refuse(v, x)
	}
	refuse(v, append(bytes.Clone(wire), wire...))
	for _, change := range []func(*vethVacant){
		func(v *vethVacant) { v.HostPort++ },
		func(v *vethVacant) { v.GuestFD++ },
		func(v *vethVacant) { v.Review.Challenge[0]++ },
		func(v *vethVacant) { v.Reserved = false },
		func(v *vethVacant) { v.Contained = false },
		func(v *vethVacant) { v.Review.Plan.PeerIDs[1]++ },
	} {
		x := v
		change(&x)
		refuse(x, wire)
	}
	if _, ok := s.verifyOffer(q, proof, l.offer.Devices); !ok {
		t.Fatal("independent fixture did not verify")
	}
	for i := range q {
		x := bytes.Clone(q)
		x[i] ^= 1
		if _, ok := s.verifyOffer(x, proof, l.offer.Devices); ok {
			t.Fatal("accepted different arm", i)
		}
	}
	for i := range proof {
		x := bytes.Clone(proof)
		x[i] ^= 1
		if _, ok := s.verifyOffer(q, x, l.offer.Devices); ok {
			t.Fatal("changed proof accepted", i)
		}
		if _, ok := s.verifyOffer(q, proof[:i], l.offer.Devices); ok {
			t.Fatal("short proof", i)
		}
	}
	f := l.offer.Devices
	for _, pair := range [][2]*os.File{{f[1], f[0]}, {f[0], f[0]}, {nil, f[1]}, {l.src.init, f[1]}} {
		if _, ok := s.verifyOffer(q, proof, pair); ok {
			t.Fatal("different descriptors accepted")
		}
	}
	s.fence.digest[0]++
	refuse(v, wire)
	if _, ok := s.verifyOffer(q, proof, f); ok {
		t.Fatal("stale marker accepted")
	}
	s.fence.digest = hold
	s.nonce[1]++
	refuse(v, wire)
	if _, ok := s.verifyOffer(q, proof, f); ok {
		t.Fatal("stale arm accepted")
	}
	s.nonce[1]--
	original := s.auth
	for _, change := range []func(*vethBirthAuthority){
		func(a *vethBirthAuthority) { a.Source.Cred.Pid = a.Owner.Cred.Pid },
		func(a *vethBirthAuthority) { a.Source.Cred.Pid = a.Plan.Owner.PID },
		func(a *vethBirthAuthority) { a.Owner.Cred.Pid = a.Plan.Owner.Target.Link.Switch.PID },
		func(a *vethBirthAuthority) { a.Owner.Cred.Uid = 10 },
		func(a *vethBirthAuthority) { a.Source.SHA256 = a.Owner.SHA256 },
		func(a *vethBirthAuthority) { a.Source.Inode = a.Owner.Inode },
		func(a *vethBirthAuthority) { a.Key = [32]byte{} },
		func(a *vethBirthAuthority) { a.Plan.Until = time.Now().UTC() },
		func(a *vethBirthAuthority) { a.Plan.Until = time.Now().UTC().Add(2 * time.Minute) },
	} {
		s.auth = original
		change(&s.auth)
		if s.auth.valid() {
			t.Fatal("ambiguous or expired authority")
		}
		refuse(v, wire)
	}
	s.auth = original
	s.auth.Source.Born++
	refuse(v, wire)
	if _, ok := s.verifyOffer(q, proof, f); ok {
		t.Fatal("changed capture generation")
	}
}

func TestNativeVethBirthPrearmPrecedesFinalVacancy(t *testing.T) {
	for _, fault := range []string{"normal", "refused", "replaced", "lost-vacancy", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			l := newOwnedVethLab(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			l.creator.armBirth = func(ctx context.Context, v vethVacant, wire []byte, f *vethCreateFence) error {
				l.locked(t, ctx, v.Review)
				if !f.stable() || l.marker(t).Digest != f.digest || sha256.Sum256(wire) != l.marker(t).Record.Wire ||
					strings.Join(l.log, ",") != "review,vacant" {
					t.Fatal("prearm missed durable lock")
				}
				l.log = append(l.log, "arm")
				switch fault {
				case "refused":
					return ErrLease
				case "replaced":
					path := filepath.Join(l.s.dir, vethCreatePendingName)
					b, err := os.ReadFile(path)
					check(t, err)
					check(t, os.Rename(path, path+".previous"))
					check(t, os.WriteFile(path, b, 0600))
				case "lost-vacancy":
					return nil
				case "canceled":
					cancel()
				}
				return nil
			}
			vacant := l.creator.vacant
			l.creator.vacant = func(ctx context.Context, r vethCreateReview) (vethVacant, error) {
				v, err := vacant(ctx, r)
				if fault == "lost-vacancy" && len(l.log) == 4 {
					v.Reserved = false
				}
				return v, err
			}
			got, err := l.creator.run(ctx, l.s, l.plan)
			if err != ErrPending || (got != [32]byte{}) != (fault == "normal") {
				t.Fatal("unexpected departure", err)
			}
			want := "review,vacant,arm,contain"
			if fault == "normal" {
				want = "review,vacant,arm,vacant,exchange,pin,read,proposal,read,contain"
			}
			if fault == "lost-vacancy" {
				want = "review,vacant,arm,vacant,contain"
			}
			if strings.Join(l.log, ",") != want {
				t.Fatal("unsafe ordering", l.log)
			}
			l.assertFenced(t)
		})
	}
}

// Produce one kernel-shaped ancillary record with a fresh raw descriptor,
// just as SCM_RIGHTS duplicates the sender's files. No socket I/O.
func offlineBirthFD(t *testing.T, f *os.File, inherit bool) int {
	t.Helper()
	op := syscall.F_DUPFD_CLOEXEC
	if inherit {
		op = syscall.F_DUPFD
	}
	fd, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), uintptr(op), 3)
	if e != 0 {
		t.Fatal(e)
	}
	return int(fd)
}

func TestNativeVethBirthRightsCloseOnEveryRejection(t *testing.T) {
	l := newCustodyLab(t)
	want := syscall.Ucred{Pid: 190}
	ids := l.offer.Generation.custodyIDs()
	for _, fault := range []string{"valid", "truncated", "data-truncated", "inheritable", "wrong-peer", "wrong-user", "single", "third", "unframed", "out-of-order", "pidfd", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			cred := want
			if fault == "wrong-peer" {
				cred.Pid++
			}
			if fault == "wrong-user" {
				cred.Uid++
			}
			head := syscall.UnixCredentials(&cred)
			files := l.offer.Devices
			rights := []int{offlineBirthFD(t, files[0], fault == "inheritable")}
			if fault != "single" && fault != "pidfd" && fault != "duplicate" {
				rights = append(rights, offlineBirthFD(t, files[1], false))
			}
			if fault == "third" {
				rights = append(rights, offlineBirthFD(t, files[1], false))
			}
			if fault == "duplicate" {
				rights = append(rights, rights[0])
			}
			extra := syscall.UnixRights(rights...)
			if fault == "pidfd" {
				binary.NativeEndian.PutUint32(extra[syscall.SizeofCmsghdr-4:], 4)
			}
			oob := append(head, extra...)
			flags := syscall.MSG_CMSG_CLOEXEC
			switch fault {
			case "truncated":
				flags |= syscall.MSG_CTRUNC
			case "data-truncated":
				flags |= syscall.MSG_TRUNC
			case "unframed":
				oob = extra
			case "out-of-order":
				oob = append(extra, head...)
			}
			got, ok := birthRights(oob, flags, want)
			if ok {
				for i, f := range got {
					if !ownsVethPin(f, ids[6+i]) {
						t.Fatal("lost descriptor identity")
					}
					check(t, f.Close())
				}
			}
			if ok != (fault == "valid") || custodyCounts(t, ids) != [8]int{1, 1, 1, 1, 1, 1, 1, 1} {
				t.Fatal("wrong admission or descriptor leak", ok)
			}
		})
	}
}

func TestNativeVethBirthNoUnprovisionedExchange(t *testing.T) {
	l := newCustodyLab(t)
	b := &nativeVethBirth{}
	if s, e := b.open(t.Context(), l.plan); s != nil || e != ErrLease || !b.used.Load() {
		t.Fatal("unconfigured birth channel")
	}
	for _, how := range []string{"fixture-only", "mixed", "unconfigured"} {
		w := l.work
		if how != "fixture-only" {
			w.birth = b
		}
		if how == "unconfigured" {
			w.exchange = nil
		}
		if got, err := holdNativeVeth(t.Context(), l.s, l.plan, l.src, w); err == nil || got != [32]byte{} || l.reviews != 0 || nativeVethVault.active.Load() != nil {
			t.Fatal("native owner accepted synthetic exchange", how)
		}
	}
}

// Exercise the ordinary receipt, pin-copy, detached-read and quarantine
// path. The transport here is a byte fixture, never the live sender.
func TestNativeVethBirthRetainsVerifiedPairDespiteACKLoss(t *testing.T) {
	for _, fault := range []string{"normal", "lost-ack", "wrong-signature", "wrong-descriptors", "lost-owner"} {
		t.Run(fault, func(t *testing.T) {
			l := newCustodyLab(t)
			l.work.exchange = func(ctx context.Context, v vethVacant, wire []byte, take takeVethBirth) (int, vethAnswer, vethHandoff, error) {
				n, ack, err := l.creator.exchange(ctx, v, wire)
				check(t, err)
				s, q, proof := offlineBirth(t, l, v, wire, l.marker(t).Digest)
				sender := s.auth.Source.Cred
				files := l.offer.Devices
				if fault == "wrong-signature" {
					proof[44] ^= 1
				}
				if fault == "wrong-descriptors" {
					files[0], files[1] = files[1], files[0]
				}
				oob := append(syscall.UnixCredentials(&sender), syscall.UnixRights(offlineBirthFD(t, files[0], false), offlineBirthFD(t, files[1], false))...)
				copies, ok := birthRights(oob, syscall.MSG_CMSG_CLOEXEC, sender)
				if !ok {
					t.Fatal("fixture ancillary rejected")
				}
				defer copies[0].Close()
				defer copies[1].Close()
				offer, ok := s.verifyOffer(q, proof, copies)
				if !ok {
					return n, ack, vethHandoff{}, ErrPending
				}
				if fault == "lost-owner" {
					l.current.Epoch[0]++
				}
				ticket, err := take(offer)
				if fault == "lost-ack" {
					return n, vethAnswer{}, ticket, ErrPending
				}
				return n, ack, ticket, err
			}
			got, err := l.run(t.Context())
			good := fault == "normal"
			if err != ErrPending || (got != [32]byte{}) != good || (l.proposals != 0) != good || l.signals != 1 {
				t.Fatalf("unexpected proof or proposal after %s", fault)
			}
			want := 8
			if fault == "wrong-signature" || fault == "wrong-descriptors" {
				want = 6
			}
			if n := l.vault.retainedPins(l.marker(t).Digest); n != want {
				t.Fatalf("retained %d pins, expected %d", n, want)
			}
			l.assertFenced(t)
		})
	}
}

func TestNativeVethBirthSenderRejectsUnarmedAndNeverRetries(t *testing.T) {
	l := newCustodyLab(t)
	v := vethVacant{vethCreateReview{l.plan, [32]byte{5}}, 105, 19, true, true}
	wire := wantVethCreate(l.plan.Owner.Target, v.GuestFD, 73)
	hold := digest(vethCreateHold{vethCreateSchema, v.Review, sha256.Sum256(wire)})
	s, _, _ := offlineBirth(t, l, v, wire, hold)
	valid := s.armed
	s.armed = [ed25519.SignatureSize]byte{}
	for i := range 2 {
		if i == 1 {
			s.armed = valid
		}
		// No channel or socket exists in this fixture. The signed-arm
		// check and then the spent attempt must each independently stop it.
		n, a, q := s.send(t.Context(), nativeVethFiles{}, v, wire)
		if n != 0 || a.raw != nil || q != nil || !s.attempted.Load() {
			t.Fatal("unsafe dispatch")
		}
	}
}
