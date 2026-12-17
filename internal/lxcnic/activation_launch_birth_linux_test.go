package lxcnic

import (
	"context"
	"crypto/ed25519"
	"testing"
)

func TestNativeLaunchRequiresEnrolledOwner(t *testing.T) {
	fail := func() { t.Fatal("unenrolled host reached a callback") }
	h := NativeOwnerHost{
		WorkerSHA256: [32]byte{4}, CaptureKey: [32]byte{5},
		Authorize: func(context.Context, NativeLaunchProposal) (NativeGrant, error) { fail(); return NativeGrant{}, nil },
		SignCustody: func(context.Context, [32]byte) ([ed25519.SignatureSize]byte, error) {
			fail()
			return [ed25519.SignatureSize]byte{}, nil
		},
		Decide: func(context.Context, NativeDecision) ([ed25519.SignatureSize]byte, error) {
			fail()
			return [ed25519.SignatureSize]byte{}, nil
		},
	}
	stop, cancel := context.WithCancel(t.Context())
	cancel()
	for _, ctx := range []context.Context{nil, stop, t.Context()} {
		before := nativeVethVault.active.Load()
		e := NativeOwnerEnrollment{Current: func(context.Context) (NativeInstance, error) { fail(); return NativeInstance{}, nil }}
		if err := e.Serve(ctx, h); err != ErrNoLabProvider || nativeVethVault.active.Load() != before {
			t.Fatal("owner entry without enrollment changed custody", err)
		}
	}
}
