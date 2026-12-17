package ovscontain

import (
	"context"
	"testing"

	"fnos-router/internal/lxcnic"
)

func TestNativeGuardianRequiresPriorGrant(t *testing.T) {
	g := &guard{}
	g.measure = func(context.Context) (plan, error) { t.Fatal("unexpected observation"); return plan{}, nil }
	g.hold = func(context.Context, plan, bool, func(exchange) bool) bool {
		t.Fatal("unexpected exchange")
		return false
	}
	decide := func(context.Context, lxcnic.NativeDecision) ([64]byte, error) {
		t.Fatal("unexpected approval")
		return [64]byte{}, nil
	}
	ready := func() error { t.Fatal("unexpected ready"); return nil }
	if g.serveNativeOVS(t.Context(), lxcnic.NativeGrant{}, nil, nil, decide, ready) != errUnwitnessed || g.used || g.issuer != nil {
		t.Fatal("unapproved guard entered")
	}
}
