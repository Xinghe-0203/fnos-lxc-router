package lxcnic

import (
	"context"
	"os"
	"testing"
)

// Test the identity boundary without a provider or a switch. The owner
// borrows ordinary temporary files, and no network requests are made.
func TestVethOwnerAndLabRequireDistinctObjects(t *testing.T) {
	l := newCustodyLab(t)
	p := l.plan
	p.Ends[0].Route = p.Root
	if p.valid() {
		t.Fatal("one object accepted as both root and route socket")
	}

	_, fixture := syntheticLab(t, "")
	base, pins := fixture.Assignment, fixturePins()
	if base.id(pins) == [32]byte{} {
		t.Fatal("invalid control fixture")
	}
	bad := func(a labAssignment) {
		t.Helper()
		if a.id(pins) != [32]byte{} {
			t.Fatal("operator accepted a shared file identity")
		}
	}
	g := base.Generation
	for i, n := range g.custodyIDs() {
		for j := 0; j < i; j++ {
			a := base
			x := &a.Generation
			host, peer := &x.Ends[0], &x.Ends[1]
			roles := [...]*vethNode{&x.Init, &x.Root, &host.NS, &host.Route, &peer.NS, &peer.Route, &host.Device, &peer.Device}
			*roles[j] = n
			if x.validCustody(true) {
				t.Fatalf("pin %d reused pin %d", j, i)
			}
			bad(a)
		}
	}
	for i := 0; i < 4; i++ {
		a := base
		sw := &a.Generation.Owner.Target.Link.Switch
		files := [...]*switchFile{&a.Prepared.Catalog, &a.Prepared.Vault, &sw.Socket, &sw.Executable}
		for _, n := range g.custodyIDs() {
			files[i].Device, files[i].Inode = n.Dev, n.Ino
			bad(a)
		}
		for j := 0; j < i; j++ {
			*files[i] = *files[j]
			files[i].Changed.Sec++ // ctime drift is not another object
			bad(a)
		}
	}
}

// Even a matching generation, eight retained descriptors and a pre-existing
// preparation cannot promote a pending creation into a lab authorization.
func TestVethOwnerPendingCannotEnterOperator(t *testing.T) {
	l := newCustodyLab(t)
	scope := operatorScope{l.s}
	check(t, os.Mkdir((supervisorInputs{catalog: l.s}).privateVault().dir, 0700))
	prepared, err := scope.prepareLab(t.Context(), l.plan.Owner.Target.Intent.Approved)
	check(t, err)
	a := labAssignment{
		Prepared: prepared, Launch: [32]byte{31}, Containment: l.plan.Watch,
		Generation: l.offer.Generation, Until: l.plan.Until,
	}
	refused := func(ctx context.Context, want error) {
		t.Helper()
		if h, e := scope.runLab(ctx, a, fixturePins(), labPort{}); e != want || h != [32]byte{} {
			t.Fatalf("operator returned %v, expected %v without evidence", e, want)
		}
	}
	refused(t.Context(), ErrNoLabProvider)
	record := l.work.recordProposal
	l.work.recordProposal = func(ctx context.Context, proposal vethCleanupProposal) error {
		check(t, record(ctx, proposal))
		if proposal.Birth.Generation != a.Generation {
			t.Fatal("test did not retain the same generation")
		}
		refused(ctx, ErrBusy)
		return nil
	}
	evidence, err := l.run(t.Context())
	if err != ErrPending || evidence == [32]byte{} || l.proposals != 1 || l.signals != 1 {
		t.Fatal("missing pending creation", err)
	}
	hold := l.marker(t)
	refused(t.Context(), ErrPending)
	if l.marker(t) != hold || l.vault.retainedPins(hold.Digest) != 8 {
		t.Fatal("operator changed custody or the pending marker")
	}
	l.assertFenced(t)
}
