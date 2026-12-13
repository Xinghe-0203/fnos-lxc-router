package runtimevm

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestWithdrawTrialChecksTargetAndObservedLink(t *testing.T) {
	m, h, spec := fixture(t)
	ctx := context.Background()
	s, err := m.Create(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Start(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.Connect(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	before := len(h.mutations)
	for _, candidate := range []struct{ id, bridge, mac string }{
		{"router-missing", s.Bridge, s.MAC},
		{s.ID, "foreign", s.MAC},
		{s.ID, s.Bridge, ""},
		{s.ID, s.Bridge, "ff:ff:ff:ff:ff:ff"},
	} {
		if err := m.WithdrawTrial(ctx, candidate.id, candidate.bridge, candidate.mac); err == nil {
			t.Fatal("accepted unverified target")
		}
	}
	h.badPreview = true
	if err := m.WithdrawTrial(ctx, s.ID, s.Bridge, s.MAC); err == nil || before != len(h.mutations) {
		t.Fatal("unverified target or mismatched live XML allowed a mutation")
	}
	h.badPreview = false
	for _, failure := range []error{errors.New("simulated refusal"), nil} {
		// Even a successful exit code does not prove the live NIC changed.
		m.run = func(ctx context.Context, bin string, args ...string) (string, error) {
			if bin == "virsh" && len(args) == 6 && args[2] == "update-device" && args[3] == h.domain.UUID && args[5] == "--live" {
				return "", failure
			}
			return h.run(ctx, bin, args...)
		}
		if err := m.WithdrawTrial(ctx, s.ID, s.Bridge, s.MAC); err == nil || before != len(h.mutations) {
			t.Fatal("claimed an unverified disconnect")
		}
	}
	m.run = h.run
	h.bridges = "" // No switch or network inventory is needed for withdrawal.
	for range 2 {
		if err := m.WithdrawTrial(ctx, s.ID, s.Bridge, strings.ToUpper(s.MAC)); err != nil {
			t.Fatal(err)
		}
	}
	if len(h.mutations) != before+1 || h.mutations[before] != "update-device" || h.domain.NICs[0].Link.State != "down" {
		t.Fatal("retry was not idempotent and live-only")
	}
}
