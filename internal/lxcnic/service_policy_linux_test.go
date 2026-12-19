package lxcnic

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcprobe"
)

// Synthetic roots, stopped-state callbacks and bridge observations only.
// Stage writes at most a detached record in t.TempDir(), never a NIC.
func TestServicePolicyHostMappingAloneIsInsufficient(t *testing.T) {
	b, err := os.ReadFile("../testdata/service-policy.json")
	check(t, err)
	var lab struct{ Source, Target Request }
	check(t, json.Unmarshal(b, &lab))
	// Both states describe the same hypothetical receiver, not the old ID.
	lab.Source.ID, lab.Target.ID = testID, testID
	old, err := lab.Source.network()
	check(t, err)
	next, err := lab.Target.network()
	check(t, err)

	// Changing only host metadata does not edit static guest UCI. Check
	// the whole old site and two partial edits that must also fail.
	wrongIP, wrongDNS := lab.Target, lab.Target
	wrongIP.Address = "10.91.2.9/24"
	wrongDNS.DNS = lab.Source.DNS
	for _, tc := range []struct {
		name    string
		request Request
	}{
		{"old-site", lab.Source}, {"only-IP-differs", wrongIP}, {"only-upstream-DNS-differs", wrongDNS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stale, before, _ := fixture(t)
			guestFiles(t, before, tc.request)
			current, err := tc.request.network()
			check(t, err)
			check(t, readLAN(before.root, current))
			stale.observe = func(context.Context, string, guest.Network) (lxcprobe.SelectedBridge, error) {
				t.Fatal("stale guest LAN reached bridge observation")
				return lxcprobe.SelectedBridge{}, nil
			}
			r, err := stale.Stage(t.Context(), lab.Target, func(context.Context, Review) (Consent, error) {
				t.Fatal("stale LAN must stop before operator review")
				return Consent{}, nil
			})
			if !errors.Is(err, ErrLAN) || r != (Receipt{}) {
				t.Fatal("new host plan accepted the old guest configuration", err)
			}
			noFiles(t, stale)
			check(t, readLAN(before.root, current))
		})
	}

	// Independent, deliberately matched reference. No importer or production
	// code rewrites a restored disk; the stale fixture remains unchanged.
	planned, after, _ := fixture(t)
	guestFiles(t, after, lab.Target)
	check(t, readLAN(after.root, next))
	receipt, err := planned.Stage(t.Context(), lab.Target, func(ctx context.Context, v Review) (Consent, error) {
		if v.Request != lab.Target || v.Anchor.Name != lab.Target.Bridge {
			t.Fatal("wrong target plan")
		}
		return approve(ctx, v)
	})
	check(t, err)
	if receipt.Phase != Staged {
		t.Fatal("expected a detached record only")
	}
	check(t, planned.Recheck(t.Context(), receipt))
	after.rev += 2 // model a later stopped revision, not an actual boot
	if err := planned.Recheck(t.Context(), receipt); !errors.Is(err, ErrChanged) {
		t.Fatal("old receipt survived a revision change", err)
	}
	removed, err := planned.Withdraw(t.Context(), receipt)
	check(t, err)
	if removed.Phase != Withdrawn {
		t.Fatal("detached record not withdrawn")
	}
	if err := readLAN(after.root, old); !errors.Is(err, ErrLAN) {
		t.Fatal("target mistaken for old LAN", err)
	}
	check(t, readLAN(after.root, next))
}
