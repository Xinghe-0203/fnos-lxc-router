package lxcnic

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Use the owner's existing implementation and independently assembled
// fixture proof rather than teaching a test-only production authority.
func captureFixture(t *testing.T) (*custodyLab, *nativeBirthSession, NativeCaptureHost, [birthArmSize]byte, NativeCaptureOffer) {
	t.Helper()
	l := newCustodyLab(t)
	v := vethVacant{vethCreateReview{l.plan, [32]byte{5}}, 105, 19, true, true}
	wire := wantVethCreate(l.plan.Owner.Target, v.GuestFD, 73)
	hash := sha256.Sum256(wire)
	hold := digest(vethCreateHold{vethCreateSchema, v.Review, hash})
	session, q, proof := offlineBirth(t, l, v, wire, hold)
	h := NativeCaptureHost{Review: v.Review, HostPort: v.HostPort,
		Owner: session.auth.Owner, Source: session.auth.Source, Key: session.auth.Key}
	h.Arm = func(ctx context.Context, a NativeCaptureArm) ([64]byte, error) {
		frame, err := a.SignatureInput()
		if err != nil || !bytes.Equal(frame[:], q) {
			return [64]byte{}, ErrReview
		}
		return session.armed, nil
	}
	frame := [birthArmSize]byte(q)
	a, err := h.decode(frame)
	check(t, err)
	e := NativeCaptureEvent{Arm: a, HostPort: v.HostPort, Sequence: 73, GuestFD: v.GuestFD, Wire: hash}
	for i, end := range l.offer.Generation.Ends {
		e.Devices[i] = end.Device
	}
	offer := NativeCaptureOffer{Event: e, Originals: l.offer.Devices, Signature: [64]byte(proof[32:])}
	output, err := offer.proof(a)
	if err != nil || !bytes.Equal(output[:], proof) {
		t.Fatal("source statement does not match the independent owner fixture")
	}
	return l, session, h, frame, offer
}

func TestNativeCaptureArmExactReview(t *testing.T) {
	_, session, h, frame, o := captureFixture(t)
	for i := range frame {
		x := frame
		x[i] ^= 1
		a, err := h.decode(x)
		if err == nil {
			// The owner draws this nonce, but a different nonce can
			// neither reuse the existing arm nor the signed offer.
			if i < 40 || i >= 72 || ed25519.Verify(h.Key[:], x[:], session.armed[:]) {
				t.Fatal("accepted modified commitment", i)
			}
			if _, e := o.proof(a); e == nil {
				t.Fatal("replayed offer", i)
			}
		}
	}
	for _, mutate := range []func(*NativeCaptureHost){
		func(h *NativeCaptureHost) { h.Review.Challenge = [32]byte{} },
		func(h *NativeCaptureHost) { h.Review.Plan.Watch[0]++ },
		func(h *NativeCaptureHost) { h.Owner.Born++ },
		func(h *NativeCaptureHost) { h.Source.SHA256 = h.Owner.SHA256 },
		func(h *NativeCaptureHost) { h.Source.Cred.Pid = h.Owner.Cred.Pid },
		func(h *NativeCaptureHost) { h.Key = [32]byte{1} },
		func(h *NativeCaptureHost) { h.HostPort++ },
		func(h *NativeCaptureHost) { h.Review.Plan.Until = time.Now().UTC() },
	} {
		bad := h
		mutate(&bad)
		if a, err := bad.decode(frame); err == nil || a != (NativeCaptureArm{}) {
			t.Fatal("different or expired enrollment")
		}
	}
	a := o.Event.Arm
	for _, nonce := range [][32]byte{{}, h.Review.Challenge} {
		a.Nonce = nonce
		if _, err := a.SignatureInput(); err == nil {
			t.Fatal("nonce reuse")
		}
	}
	if o.intact() {
		t.Fatal("plain temporary directories treated as real sysfs")
	}
	// Even valid test signatures never activate an unprovisioned service.
	if err := ServeNativeCapture(t.Context(), h, nil); err != ErrNoLabProvider {
		t.Fatal(err)
	}
}

func TestNativeCaptureSingleAttempt(t *testing.T) {
	_, _, h, frame, _ := captureFixture(t)
	for _, failure := range []string{"accepted", "canceled", "refused", "wrong-key"} {
		t.Run(failure, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var slot nativeCaptureSlot
			var calls, answers atomic.Int32
			service := h
			service.Arm = func(ctx context.Context, a NativeCaptureArm) ([64]byte, error) {
				calls.Add(1)
				sig, err := h.Arm(ctx, a)
				switch failure {
				case "canceled":
					cancel()
				case "refused":
					err = ErrReview
				case "wrong-key":
					sig[0]++
				}
				return sig, err
			}
			var flight sync.WaitGroup
			for range 8 {
				flight.Add(1)
				go func() {
					defer flight.Done()
					a, sig, err := slot.signArm(ctx, service, frame)
					if err == nil {
						if failure != "accepted" || a.Review != h.Review || !ed25519.Verify(h.Key[:], frame[:], sig[:]) {
							t.Error("invalid arm")
						}
						answers.Add(1)
					} else if a != (NativeCaptureArm{}) || sig != ([64]byte{}) {
						t.Error("partial output")
					}
				}()
			}
			flight.Wait()
			if calls.Load() != 1 || answers.Load() > 1 || (answers.Load() == 1) != (failure == "accepted") {
				t.Fatal("reused or lost capture", calls.Load(), answers.Load())
			}
			if _, _, err := slot.signArm(t.Context(), h, frame); err == nil {
				t.Fatal("successful retry")
			}
		})
	}
}

func TestNativeCaptureRegistrationProof(t *testing.T) {
	l, session, _, frame, o := captureFixture(t)
	a := o.Event.Arm
	statement, err := o.Event.SignatureInput()
	check(t, err)
	sig := ed25519.Sign(fixtureKey(50), statement[:])
	if !bytes.Equal(sig, o.Signature[:]) {
		t.Fatal("incorrect proof encoding")
	}
	proof, err := o.proof(a)
	check(t, err)
	accepted, ok := session.verifyOffer(frame[:], proof[:], o.Originals)
	if !ok || accepted.Generation != l.offer.Generation || accepted.Hold != a.Marker {
		t.Fatal("owner failed to verify pair")
	}
	for name, mutate := range map[string]func(*NativeCaptureOffer){
		"wire":      func(x *NativeCaptureOffer) { x.Event.Wire[0]++ },
		"seq":       func(x *NativeCaptureOffer) { x.Event.Sequence += 2 },
		"parity":    func(x *NativeCaptureOffer) { x.Event.Sequence++ },
		"port":      func(x *NativeCaptureOffer) { x.Event.HostPort++ },
		"fd":        func(x *NativeCaptureOffer) { x.Event.GuestFD++ },
		"bad-fd":    func(x *NativeCaptureOffer) { x.Event.GuestFD = 2 },
		"repeat":    func(x *NativeCaptureOffer) { x.Event.Devices[0] = x.Event.Devices[1] },
		"aliased":   func(x *NativeCaptureOffer) { x.Event.Devices[0] = x.Event.Arm.Review.Plan.Init },
		"different": func(x *NativeCaptureOffer) { x.Event.Devices[0].Ino++ },
		"signature": func(x *NativeCaptureOffer) { x.Signature[0]++ },
		"nonce":     func(x *NativeCaptureOffer) { x.Event.Arm.Nonce[0]++ },
		"marker":    func(x *NativeCaptureOffer) { x.Event.Arm.Marker[0]++ },
	} {
		t.Run(name, func(t *testing.T) {
			bad := o
			mutate(&bad)
			if b, err := bad.proof(a); err == nil || b != ([birthProofSize]byte{}) {
				t.Fatal("unbound pair")
			}
		})
	}
}
