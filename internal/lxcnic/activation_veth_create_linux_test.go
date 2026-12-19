package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Linux UAPI framing expected by the fixture, independent of the encoder.
// No netlink connection, network namespace, network device or real owner.
func wantVethCreate(tg cycleTarget, fd, seq uint32) []byte {
	k := tg.Link
	end := func(name, rawMAC string, index int) []byte {
		mac, _ := net.ParseMAC(rawMAC)
		return bytes.Join([][]byte{
			vethWord(0), vethWord(uint32(index)), vethWord(0), vethWord(1),
			vethAttr(3, []byte(name+"\x00")), vethAttr(1, mac), vethAttr(4, vethWord(uint32(k.MTU))),
		}, nil)
	}
	peer := append(end(k.PeerName, k.PeerMAC, k.PeerIndex), vethAttr(28, vethWord(fd))...)
	nested := append(vethAttr(1, []byte("veth\x00")), vethAttr(2, vethAttr(1, peer))...)
	host := append(end(k.HostName, k.HostMAC, k.HostIndex), vethAttr(18, nested)...)
	return bytes.Join([][]byte{vethWord(uint32(len(host) + 16)),
		binary.NativeEndian.AppendUint16(nil, 16),
		binary.NativeEndian.AppendUint16(nil, 0x605), vethWord(seq), vethWord(0), host}, nil)
}

func TestOwnedVethWireDownExclusiveAndScoped(t *testing.T) {
	tg := labTarget(labIntent(t))
	want := wantVethCreate(tg, 19, 307)
	if got := vethCreateWire(tg, 19, 307); !bytes.Equal(got, want) {
		t.Fatalf("unexpected RTM_NEWLINK payload: %x", got)
	}
	if bytes.Contains(want, []byte(tg.Intent.Approved.ID)) ||
		bytes.Contains(want, []byte(tg.Intent.Pin.Local.Name)) ||
		bytes.Contains(want, []byte(tg.Intent.Pin.Uplink.Name)) {
		t.Fatal("external identity, master or parent leaked into request")
	}
	for _, edit := range []func(*cycleTarget){
		func(t *cycleTarget) { t.Link.HostName = "eno1" },
		func(t *cycleTarget) { t.Link.PeerName = "eth9" },
		func(t *cycleTarget) { t.Link.HostIndex = t.Intent.Pin.Local.IfIndex },
		func(t *cycleTarget) { t.Link.PeerIndex = 1 },
		func(t *cycleTarget) { t.Link.PeerLinkNS = t.Link.PeerNS },
		func(t *cycleTarget) { t.Link.PeerMAC = t.Link.HostMAC },
		func(t *cycleTarget) { t.Link.MTU = 1 },
		func(t *cycleTarget) { t.Link.HostKind = "bridge" },
	} {
		x := tg
		edit(&x)
		if vethCreateWire(x, 19, 307) != nil {
			t.Fatal("broadened wire scope")
		}
	}
	for _, fd := range []uint32{0, 1, 2, math.MaxUint32} {
		if vethCreateWire(tg, fd, 307) != nil {
			t.Fatal("invalid guest fd admitted")
		}
	}
	if vethCreateWire(tg, 19, 0) != nil {
		t.Fatal("zero seq admitted")
	}
	// Host and peer ifindexes may be equal; they are in different netns.
	tg.Link.PeerIndex = tg.Link.HostIndex
	tg.Link.HostIfLink = tg.Link.PeerIndex
	if got := vethCreateWire(tg, 19, 307); !bytes.Equal(got, wantVethCreate(tg, 19, 307)) {
		t.Fatal("valid namespace-local index reused across namespaces rejected")
	}
}

func ownedVethAck(wire []byte, port uint32) vethAnswer {
	o := binary.NativeEndian
	b := make([]byte, 20, 36)
	o.PutUint32(b, 36)
	o.PutUint16(b[4:], 2)
	o.PutUint16(b[6:], 0x100)
	copy(b[8:12], wire[8:12])
	o.PutUint32(b[12:], port)
	return vethAnswer{port, syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}, 0, append(b, wire[:16]...)}
}

func TestOwnedVethAckIsExactAndSingle(t *testing.T) {
	wire := wantVethCreate(labTarget(labIntent(t)), 19, 307)
	frame := func() vethAnswer { return ownedVethAck(wire, 2321) }
	if !vethCreateAck(frame(), wire, 2321) {
		t.Fatal("Linux success shape rejected")
	}
	b := frame().raw
	for i := range b {
		a := frame()
		a.raw[i] ^= 1
		if vethCreateAck(a, wire, 2321) {
			t.Fatal("accepted changed ack byte", i)
		}
		a = frame()
		a.raw = a.raw[:i]
		if vethCreateAck(a, wire, 2321) {
			t.Fatal("accepted short ack", i)
		}
	}
	for _, edit := range []func(*vethAnswer){
		func(a *vethAnswer) { a.port++ },
		func(a *vethAnswer) { a.from.Pid = 2321 },
		func(a *vethAnswer) { a.from.Groups = 1 },
		func(a *vethAnswer) { a.flags = syscall.MSG_TRUNC },
		func(a *vethAnswer) { a.flags = syscall.MSG_CTRUNC },
		func(a *vethAnswer) { a.raw = append(a.raw, a.raw...) },
		func(a *vethAnswer) {
			a.raw = append(a.raw, 0, 0, 0, 0)
			binary.NativeEndian.PutUint32(a.raw, uint32(len(a.raw)))
		},
	} {
		a := frame()
		edit(&a)
		if vethCreateAck(a, wire, 2321) {
			t.Fatal("ambiguous or spoofed ack")
		}
	}
}

type ownedVethLab struct {
	s         storage
	plan      vethCreatePlan
	creator   vethCreator
	pinBirth  func(context.Context, vethCreateReceipt) (vethBirth, error)
	readBirth func(context.Context, vethCreateReceipt) (vethBirth, error)
	review    vethCreateReview
	evidence  vethBirth
	request   []byte
	log       []string
}

func newOwnedVethLab(t *testing.T) *ownedVethLab {
	t.Helper()
	m, _, d, i := pendingFixture(t)
	d.close()
	dst := filepath.Join(filepath.Dir(m.store.dir), DirectoryName)
	check(t, os.Rename(m.store.dir, dst))
	l := &ownedVethLab{s: storage{dir: dst, owner: m.store.owner}}
	tg := labTarget(i)
	p := vethCreatePlan{Owner: vethOwner{tg, [32]byte{16}, [32]byte{17}, 81, 92},
		Init: vethNode{3, 31}, Root: vethNode{4, 41}, PeerIDs: [2]uint32{0, 9},
		Watch: [32]byte{18}, Until: time.Now().UTC().Add(30 * time.Second)}
	for i, e := range tg.Link.vethEnds() {
		p.Ends[i] = vethEndNodes{NS: vethNode{5, e.ns}, Route: vethNode{6, uint64(i + 8)}}
	}
	l.plan = p
	l.creator.review = func(ctx context.Context, r vethCreateReview) (vethCreateConsent, error) {
		l.log = append(l.log, "review")
		if r.Plan != p || r.Challenge == [32]byte{} || ctx.Err() != nil {
			t.Fatal("invalid review target")
		}
		d, err := l.s.lock()
		check(t, err)
		d.close()
		l.review = r
		return vethCreateConsent{r.Challenge, true}, nil
	}
	l.creator.vacant = func(ctx context.Context, r vethCreateReview) (vethVacant, error) {
		l.locked(t, ctx, r)
		l.log = append(l.log, "vacant")
		return vethVacant{r, 2321, 19, true, true}, nil
	}
	l.creator.exchange = func(ctx context.Context, v vethVacant, raw []byte) (int, vethAnswer, error) {
		l.locked(t, ctx, v.Review)
		l.log = append(l.log, "exchange")
		due, ok := ctx.Deadline()
		if !ok || time.Until(due) > 2*time.Second || ctx.Err() != nil || !v.Reserved || !v.Contained {
			t.Fatal("unbounded allocation")
		}
		if !bytes.Equal(raw, wantVethCreate(tg, v.GuestFD, binary.NativeEndian.Uint32(raw[8:]))) {
			t.Fatal("wrong owned wire")
		}
		e := l.marker(t)
		if e.Record.Review != l.review || e.Record.Wire != sha256.Sum256(raw) ||
			e.Record.Schema != vethCreateSchema || e.Digest != digest(e.Record) {
			t.Fatal("allocation without exact readback fence")
		}
		l.request = bytes.Clone(raw)
		return len(raw), ownedVethAck(raw, v.HostPort), nil
	}
	l.pinBirth = func(ctx context.Context, r vethCreateReceipt) (vethBirth, error) {
		l.log = append(l.log, "pin")
		l.locked(t, ctx, l.review)
		if r.Hold != l.marker(t).Digest || len(l.request) == 0 ||
			r.Ack != sha256.Sum256(ownedVethAck(l.request, 2321).raw) {
			t.Fatal("receipt mismatch")
		}
		g := vethGeneration{p.Owner, p.Init, p.Root, p.Ends}
		for j := range g.Ends {
			g.Ends[j].Device = vethNode{7, uint64(j + 70)}
		}
		l.evidence = vethBirth{r, g, p.PeerIDs, [32]byte{45}}
		return l.evidence, nil
	}
	l.readBirth = func(ctx context.Context, r vethCreateReceipt) (vethBirth, error) {
		l.log = append(l.log, "read")
		l.locked(t, ctx, l.review)
		if r != l.evidence.Receipt {
			t.Fatal("birth read of unowned target")
		}
		return l.evidence, nil
	}
	l.creator.withBirth = func(ctx context.Context, f *vethCreateFence, r vethCreateReceipt, use func(readHeldVethBirth) bool) bool {
		l.locked(t, ctx, l.review)
		if f.digest != r.Hold || !f.stable() {
			t.Fatal("readback did not use the locked marker")
		}
		first := true
		return use(func() (vethBirth, error) {
			if first {
				first = false
				return l.pinBirth(ctx, r)
			}
			return l.readBirth(ctx, r)
		})
	}
	l.creator.recordProposal = func(ctx context.Context, out vethCleanupProposal) error {
		l.log = append(l.log, "proposal")
		l.locked(t, ctx, l.review)
		if out != (vethCleanupProposal{p, l.evidence}) {
			t.Fatal("unscoped cleanup suggestion")
		}
		return nil
	}
	l.creator.contain = func(ctx context.Context, r vethCreateReview) error {
		l.log = append(l.log, "contain")
		l.locked(t, ctx, r)
		return nil
	}
	return l
}

func (l *ownedVethLab) locked(t *testing.T, ctx context.Context, r vethCreateReview) {
	t.Helper()
	if d, err := l.s.lock(); d != nil || err != ErrBusy {
		t.Fatal("missing original catalog lock", err)
	}
	if r != l.review || ctx.Err() != nil {
		t.Fatal("unbound callback")
	}
}

func (l *ownedVethLab) marker(t *testing.T) vethCreateEnvelope {
	t.Helper()
	path := filepath.Join(l.s.dir, vethCreatePendingName)
	st, err := os.Stat(path)
	check(t, err)
	if st.Mode() != 0600 || st.Size() <= 0 || st.Size() > maxRecord {
		t.Fatal("not a protected bounded fence")
	}
	raw, err := os.ReadFile(path)
	check(t, err)
	var e vethCreateEnvelope
	check(t, json.Unmarshal(raw, &e))
	return e
}

func TestOwnedVethNormalRehearsalDoesNotPublish(t *testing.T) {
	l := newOwnedVethLab(t)
	p := l.plan
	ran := false
	check(t, WithDiskOnlyStart(l.s.dir, func(stable func() bool) error {
		ran = stable()
		return nil
	}))
	if !ran {
		t.Fatal("missing marker blocked ordinary disconnected start")
	}
	proof, err := l.creator.run(t.Context(), l.s, p)
	if err != ErrPending || proof == [32]byte{} {
		t.Fatal("no diagnostic from complete detached rehearsal", err)
	}
	if got := strings.Join(l.log, ","); got != "review,vacant,vacant,exchange,pin,read,proposal,read,contain" {
		t.Fatal("wrong order", got)
	}
	l.assertFenced(t)
	if proof, err = l.creator.run(t.Context(), l.s, p); err != ErrPending || proof != [32]byte{} ||
		strings.Join(l.log, ",") != "review,vacant,vacant,exchange,pin,read,proposal,read,contain" {
		t.Fatal("existing marker permitted retry")
	}
}

func (l *ownedVethLab) assertFenced(t *testing.T) {
	t.Helper()
	if d, fingerprint, err := l.s.lockOrReport(); d != nil || fingerprint != [32]byte{} || err != ErrPending {
		t.Fatal("marker mistaken for OVS evidence or released", err)
	}
	if err := WithDiskOnlyStart(l.s.dir, func(func() bool) error { t.Fatal("pending veth allowed start"); return nil }); err != ErrPending {
		t.Fatal("missing native start interlock", err)
	}
}

func TestOwnedVethUnexpectedFencesNeverAuthorize(t *testing.T) {
	for _, style := range []string{"empty", "bad-json", "symlink", "directory", "forgery"} {
		t.Run(style, func(t *testing.T) {
			l := newOwnedVethLab(t)
			path := filepath.Join(l.s.dir, vethCreatePendingName)
			switch style {
			case "empty":
				check(t, os.WriteFile(path, nil, 0600))
			case "bad-json":
				check(t, os.WriteFile(path, []byte("{"), 0600))
			case "symlink":
				check(t, os.Symlink("missing", path))
			case "directory":
				check(t, os.Mkdir(path, 0700))
			case "forgery":
				check(t, os.WriteFile(path, []byte(`{"Digest":[18]}`), 0600))
			}
			l.assertFenced(t)
			if got, e := l.creator.run(t.Context(), l.s, l.plan); got != [32]byte{} || e != ErrPending || len(l.log) != 0 {
				t.Fatal("fabricated marker reused as authority", e)
			}
		})
	}
}

func TestOwnedVethBrokenReviewAndReservationNeverWrite(t *testing.T) {
	for _, edit := range []func(*ownedVethLab){
		func(l *ownedVethLab) { l.plan.Ends[0].Device = vethNode{7, 9} },
		func(l *ownedVethLab) { l.plan.Ends[0].Route = l.plan.Ends[1].Route },
		func(l *ownedVethLab) { l.plan.Watch = l.plan.Owner.Epoch },
		func(l *ownedVethLab) { l.plan.Owner.InitGeneration = [32]byte{} },
		func(l *ownedVethLab) { l.plan.Until = time.Now().UTC().Add(-time.Second) },
		func(l *ownedVethLab) { l.plan.PeerIDs[0] = math.MaxUint32 },
		func(l *ownedVethLab) {
			l.creator.review = func(context.Context, vethCreateReview) (vethCreateConsent, error) {
				return vethCreateConsent{l.plan.Owner.Target.Intent.Approved.Digest, true}, nil
			}
		},
		func(l *ownedVethLab) {
			l.creator.vacant = func(ctx context.Context, r vethCreateReview) (vethVacant, error) {
				return vethVacant{r, 2321, 19, false, true}, nil
			}
		},
	} {
		l := newOwnedVethLab(t)
		edit(l)
		got, err := l.creator.run(t.Context(), l.s, l.plan)
		if got != [32]byte{} || err == nil || slices.Contains(l.log, "exchange") {
			t.Fatal("unsafe acceptance")
		}
		if _, e := os.Lstat(filepath.Join(l.s.dir, vethCreatePendingName)); !os.IsNotExist(e) {
			t.Fatal("wrote marker during denied review")
		}
	}
}

func TestOwnedVethLostOrBadAckStaysFenced(t *testing.T) {
	for _, fault := range []string{"loss", "short", "nak", "reply-truncated", "wrong-port", "replaced-request", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			l := newOwnedVethLab(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			send := l.creator.exchange
			l.creator.exchange = func(ctx context.Context, v vethVacant, b []byte) (int, vethAnswer, error) {
				n, a, err := send(ctx, v, b)
				switch fault {
				case "loss":
					err = io.ErrUnexpectedEOF
				case "short":
					n--
				case "nak":
					binary.NativeEndian.PutUint32(a.raw[16:], 0xffffffef) // EEXIST on target kernel
				case "reply-truncated":
					a.raw = a.raw[:len(a.raw)-1]
				case "wrong-port":
					a.port++
				case "replaced-request":
					b[25] ^= 1
				case "cancel":
					cancel()
				}
				return n, a, err
			}
			proof, err := l.creator.run(ctx, l.s, l.plan)
			if proof != [32]byte{} || err != ErrPending || strings.Join(l.log, ",") != "review,vacant,vacant,exchange,contain" {
				t.Fatal("uncertain allocation requested cleanup/retry", err, l.log)
			}
			l.assertFenced(t)
		})
	}
}

func TestOwnedVethChangedFenceOrPeerNeverExchanges(t *testing.T) {
	for _, fault := range []string{"fd-replaced", "peer-replaced", "same-bytes-new-inode", "in-place-damage", "mode-drift"} {
		t.Run(fault, func(t *testing.T) {
			l := newOwnedVethLab(t)
			read := l.creator.vacant
			count := 0
			l.creator.vacant = func(ctx context.Context, r vethCreateReview) (vethVacant, error) {
				got, err := read(ctx, r)
				count++
				if count != 2 {
					return got, err
				}
				name := filepath.Join(l.s.dir, vethCreatePendingName)
				switch fault {
				case "fd-replaced":
					got.GuestFD++
				case "peer-replaced":
					got.Review.Plan.Ends[1].NS.Ino++
				case "same-bytes-new-inode":
					raw, e := os.ReadFile(name)
					check(t, e)
					check(t, os.Rename(name, name+".moved"))
					check(t, os.WriteFile(name, raw, 0600))
				case "in-place-damage":
					check(t, os.WriteFile(name, []byte("broken"), 0600))
				case "mode-drift":
					check(t, os.Chmod(name, 0640))
				}
				return got, err
			}
			proof, err := l.creator.run(t.Context(), l.s, l.plan)
			if proof != [32]byte{} || err != ErrPending || strings.Join(l.log, ",") != "review,vacant,vacant,contain" {
				t.Fatal("stale fence accepted", err, l.log)
			}
			l.assertFenced(t)
		})
	}
}

func TestOwnedVethNeverProposesCleanupForWrongBirth(t *testing.T) {
	for _, edit := range []func(*vethBirth){
		func(b *vethBirth) { b.Receipt.Ack[0]++ }, func(b *vethBirth) { b.Receipt.Hold[0]++ },
		func(b *vethBirth) { b.Generation.Owner.PID++ }, func(b *vethBirth) { b.Generation.Owner.Born++ },
		func(b *vethBirth) { b.Generation.Owner.Epoch[0]++ }, func(b *vethBirth) { b.Generation.Root.Ino++ },
		func(b *vethBirth) { b.Generation.Ends[0].Device.Ino++ }, func(b *vethBirth) { b.Generation.Ends[1].Device.Dev++ },
		func(b *vethBirth) { b.Generation.Ends[0].Route.Ino++ }, func(b *vethBirth) { b.Generation.Ends[1].NS.Dev++ },
		func(b *vethBirth) { b.PeerIDs[0]++ }, func(b *vethBirth) { b.Evidence[0]++ },
	} {
		l := newOwnedVethLab(t)
		read := l.readBirth
		l.readBirth = func(ctx context.Context, r vethCreateReceipt) (vethBirth, error) {
			b, e := read(ctx, r)
			edit(&b)
			return b, e
		}
		got, err := l.creator.run(t.Context(), l.s, l.plan)
		if got != [32]byte{} || err != ErrPending || slices.Contains(l.log, "proposal") {
			t.Fatal("name/index reused or changed observation accepted")
		}
		l.assertFenced(t)
	}
}

func TestOwnedVethIndependentContainmentFailureWithholdsProof(t *testing.T) {
	l := newOwnedVethLab(t)
	notify := l.creator.contain
	l.creator.contain = func(ctx context.Context, r vethCreateReview) error {
		check(t, notify(ctx, r))
		return errors.New("untrusted error must not escape")
	}
	if got, err := l.creator.run(t.Context(), l.s, l.plan); got != [32]byte{} || err != ErrPending {
		t.Fatal("uncontained proof accepted", err)
	}
	l.assertFenced(t)
}

func TestOwnedVethCompetingAttemptCannotWriteSecondRequest(t *testing.T) {
	l := newOwnedVethLab(t)
	wait, arrived := make(chan struct{}), make(chan struct{})
	perform := l.creator.exchange
	l.creator.exchange = func(ctx context.Context, v vethVacant, b []byte) (int, vethAnswer, error) {
		close(arrived)
		<-wait
		return perform(ctx, v, b)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := l.creator.run(t.Context(), l.s, l.plan)
		if err != ErrPending {
			t.Error("first did not remain fenced", err)
		}
	}()
	select {
	case <-arrived:
	case <-time.After(time.Second):
		close(wait)
		wg.Wait()
		t.Fatal("no first exchange")
	}
	_, err := l.creator.run(t.Context(), l.s, l.plan)
	close(wait)
	wg.Wait()
	if err != ErrBusy || strings.Join(l.log, ",") != "review,vacant,vacant,exchange,pin,read,proposal,read,contain" {
		t.Fatal("competing request made progress", err, l.log)
	}
	l.assertFenced(t)
}

func TestOwnedVethMarkerAppearingDuringDiskOnlyStartInvalidatesReadback(t *testing.T) {
	l := newOwnedVethLab(t)
	err := WithDiskOnlyStart(l.s.dir, func(stable func() bool) error {
		if !stable() {
			t.Fatal("clean catalog rejected")
		}
		check(t, os.WriteFile(filepath.Join(l.s.dir, vethCreatePendingName), []byte("torn"), 0600))
		if stable() {
			t.Fatal("unresolved allocation not detected before disk-only dispatch")
		}
		return ErrPending
	})
	if err != ErrPending {
		t.Fatal("pending start was not blocked")
	}
	l.assertFenced(t)
}

func TestOwnedVethMissingBirthOrPostProposalDriftWithholdsProof(t *testing.T) {
	for _, fault := range []string{"wrong-pin", "missing-pin", "record-failed", "later-drift"} {
		t.Run(fault, func(t *testing.T) {
			l := newOwnedVethLab(t)
			pin, read := l.pinBirth, l.readBirth
			count := 0
			l.pinBirth = func(ctx context.Context, r vethCreateReceipt) (vethBirth, error) {
				b, e := pin(ctx, r)
				if fault == "wrong-pin" {
					b.Generation.Ends[0].NS.Ino++
				}
				if fault == "missing-pin" {
					return vethBirth{}, io.ErrUnexpectedEOF
				}
				return b, e
			}
			l.readBirth = func(ctx context.Context, r vethCreateReceipt) (vethBirth, error) {
				b, e := read(ctx, r)
				count++
				if fault == "later-drift" && count == 2 {
					b.Evidence[1]++
				}
				return b, e
			}
			record := l.creator.recordProposal
			l.creator.recordProposal = func(ctx context.Context, p vethCleanupProposal) error {
				check(t, record(ctx, p))
				if fault == "record-failed" {
					return io.ErrShortWrite
				}
				return nil
			}
			got, err := l.creator.run(t.Context(), l.s, l.plan)
			if err != ErrPending || got != [32]byte{} {
				t.Fatal("diagnostic claimed on missing birth or stale proposal", err)
			}
			if fault == "wrong-pin" || fault == "missing-pin" {
				if slices.Contains(l.log, "read") || slices.Contains(l.log, "proposal") {
					t.Fatal("attempted reconciliation with unverified birth")
				}
			}
			l.assertFenced(t)
		})
	}
}
