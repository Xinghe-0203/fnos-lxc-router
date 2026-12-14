package lxclocal

import (
	"context"
	"errors"
	"testing"
)

func TestFreshReceiverRequiresUnusedDigestAndMapping(t *testing.T) {
	c, h, op := fixture(t)
	ctx := t.Context()
	m := op.Mapping
	location, err := c.FreshReceiver(ctx, op.RootfsSHA256, m.UIDBase, m.GIDBase)
	must(t, err)
	must(t, c.WithReviewedMapping(ctx, op.RootfsSHA256, m.UIDBase, m.GIDBase, location, guest))
	other := Mapping{m.UIDBase + 65536, m.GIDBase + 65536}
	a := logicalHost(c, h)
	a.dedicate(t, other)
	next := digest("another cold copy")
	before := diskInventory(t, c)
	for _, tc := range []struct {
		name, key string
		ids       Mapping
	}{
		{"already-prepared", op.RootfsSHA256, m},
		{"mapping-in-use", next, m},
		{"digest-in-use", op.RootfsSHA256, other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pin, err := c.FreshReceiver(ctx, tc.key, tc.ids.UIDBase, tc.ids.GIDBase)
			if !errors.Is(err, ErrOwnership) || pin != [32]byte{} {
				t.Fatalf("offered occupied restore target: %v", err)
			}
		})
	}
	if pin, err := c.FreshReceiver(ctx, next, other.UIDBase, other.GIDBase); err != nil || pin == [32]byte{} {
		t.Fatal("independent receiver refused", err)
	}
	got, err := c.CheckPrepared(ctx, op.RootfsSHA256, m.UIDBase, m.GIDBase)
	must(t, err)
	if got.Receiver != location || diskInventory(t, c) != before || len(h.calls) != 0 {
		t.Fatal("preflight altered original disk or invoked LXC")
	}
}

func TestFreshReceiverRejectsInvalidOrCanceledRequest(t *testing.T) {
	c, h, op := fixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m := op.Mapping
	before := diskInventory(t, c)
	for _, tc := range []struct {
		ctx    context.Context
		digest string
		ids    Mapping
		want   error
	}{
		{t.Context(), "../other", m, ErrInvalid},
		{t.Context(), op.RootfsSHA256, Mapping{}, ErrInvalid},
		{ctx, op.RootfsSHA256, m, context.Canceled},
	} {
		pin, err := c.FreshReceiver(tc.ctx, tc.digest, tc.ids.UIDBase, tc.ids.GIDBase)
		if !errors.Is(err, tc.want) || pin != [32]byte{} {
			t.Fatalf("got %v, want %v without location", err, tc.want)
		}
	}
	if diskInventory(t, c) != before || len(h.calls) != 0 {
		t.Fatal("rejected preflight altered storage or invoked LXC")
	}
}
