package ovscontain

import (
	"bytes"
	"crypto/ed25519"
	"syscall"
	"testing"

	"fnos-router/internal/lxcnic"
)

// Offline wire vectors only. This fixture never supplies an affirmative
// endpoint, guard, usable key or live connection to production code.
func TestMeasurementIndependentWitness(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	cred := syscall.Ucred{Pid: 42}
	w := measurementWitness{
		policy: [32]byte{5}, public: [32]byte(key[32:]),
		roles:  [4][32]byte{{1}, {2}, {3}, {4}},
		peer:   lxcnic.CustodyPeer{Cred: cred, Born: 87, Device: 3, Inode: 44, Changed: syscall.Timespec{Sec: 10}, SHA256: [32]byte{77}},
		socket: node{21, 29},
	}
	id := w.fence()
	if id == [32]byte{} {
		t.Fatal("missing commitment")
	}
	v := w
	v.roles[2] = w.public
	if v.fence() != [32]byte{} {
		t.Fatal("role substituted")
	}
	v = w
	v.roles[3] = v.roles[0]
	if v.fence() != [32]byte{} {
		t.Fatal("duplicate pin")
	}
	v = w
	v.peer.Born++
	if v.fence() == id {
		t.Fatal("service generation ignored")
	}
	v = w
	v.policy[1]++
	if v.fence() == id {
		t.Fatal("changed policy")
	}
	p, a := measureFixture()
	p.Fence = id
	if g, err := newMeasuredGuard(t.Context(), p, &measurementPins{anchor: a}, w); g != nil || err == nil {
		t.Fatal("authorized without a witness")
	}
	packet := syscall.UnixCredentials(&cred)
	if !w.sender(packet, 0) || w.sender(packet, syscall.MSG_CTRUNC) || w.sender(append(packet, packet...), 0) || w.sender(nil, 0) {
		t.Fatal("credential framing")
	}
	cred.Pid++
	if w.sender(syscall.UnixCredentials(&cred), 0) {
		t.Fatal("other sender")
	}
	nonce := [32]byte{10}
	q := measureAsk(id, nonce, [32]byte{})
	if string(q[:8]) != "FVR-MW01" || measureAsk(id, id, [32]byte{}) != (measurementQuestion{}) {
		t.Fatal("question")
	}
	reply := func(phase measurementPhase) []byte {
		data := append(bytes.Clone(q[:]), byte(phase))
		return append([]byte{byte(phase)}, ed25519.Sign(key, data)...)
	}
	frame := reply(measureAttached)
	if w.verify(q, frame) != measureAttached || w.verify(q, reply(measureProbe)) != 0 || w.verify(q, frame[:len(frame)-1]) != 0 ||
		w.verify(q, append(frame, 0)) != 0 {
		t.Fatal("phase or framing")
	}
	for _, i := range []int{0, 8, 40, 72, 103} {
		other := q
		other[i]++
		if w.verify(other, frame) != 0 {
			t.Fatal("replay")
		}
	}
	frame[0] = byte(measureWithdrawn)
	if w.verify(q, frame) != 0 {
		t.Fatal("phase change")
	}
}

func TestMeasurementNoSkippedPhases(t *testing.T) {
	for _, last := range []measurementPhase{0, measureDetached, measureAttached, measureWithdrawn, measureProbe, 255} {
		for _, next := range []measurementPhase{0, measureDetached, measureAttached, measureWithdrawn, measureProbe, 255} {
			unarmed := next == measureDetached && (last == 0 || last == measureDetached)
			armed := last == 0 && next == measureDetached || last == measureDetached && (next == measureDetached || next == measureAttached) ||
				last == measureAttached && (next == measureAttached || next == measureWithdrawn) || last == measureWithdrawn && next == measureWithdrawn
			if measureTransition(last, next, false) != unarmed || measureTransition(last, next, true) != armed {
				t.Fatalf("transition %d -> %d", last, next)
			}
		}
	}
}
