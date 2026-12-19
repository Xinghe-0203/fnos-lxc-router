package ovscontain

import (
	"context"
	"syscall"
	"testing"

	"fnos-router/internal/lxcnic"
)

// Cross-check the host service boundaries using only public identities,
// fabricated handles, no real process, link, authority keys or live guard.
func TestNativeGuardianMeasuredRoleBindings(t *testing.T) {
	p, a := measureFixture()
	pub := NativeMeasurementWitness{Policy: [32]byte{41}, Public: [32]byte{42}, Roles: [4][32]byte{{1}, {2}, {3}, {4}},
		Peer:   lxcnic.CustodyPeer{Cred: syscall.Ucred{Pid: 712}, Born: 87, Device: 88, Inode: 89, Changed: syscall.Timespec{Sec: 1}, SHA256: [32]byte{90}},
		Socket: NativeObject{Device: 50, Inode: 51}}
	p.Fence = pub.Fence()
	if p.Fence == [32]byte{} || pub.private().fence() != p.Fence {
		t.Fatal("missing witness commitment")
	}
	var g lxcnic.NativeGrant
	proposal := &g.Permit.Proposal
	proposal.PeerIDs = a.NSID
	proposal.CaptureKey = [32]byte{63}
	generation := &proposal.Assignment.Generation
	o := &generation.Owner
	o.PID, o.Born = a.PID, a.Born
	link := &o.Target.Link
	link.PeerName, link.PeerMAC = a.Peer.Name, a.Peer.MAC
	i := &o.Target.Intent.Pin
	i.Local.Name, i.Local.MAC = a.Local.Name, a.Local.MAC
	i.Uplink.Name, i.Uplink.MAC = a.Uplink.Name, a.Uplink.MAC
	generation.Init.Dev, generation.Init.Ino = a.Init.Device, a.Init.Inode
	peer := &generation.Ends[1]
	peer.NS.Dev, peer.NS.Ino = a.GuestNS.Device, a.GuestNS.Inode
	peer.Device.Dev, peer.Device.Ino = a.Peer.ID.Device, a.Peer.ID.Inode
	for j := range generation.Ends {
		generation.Ends[j].Route.Dev, generation.Ends[j].Route.Ino = 19, uint64(11+j)
	}
	entry := custodyEntry{Keys: pub.Roles}
	w := pub.private()
	match := func(grant lxcnic.NativeGrant, e custodyEntry) bool { return measuredIsolationRoles(p, a, w, grant, e) }
	if !match(g, entry) {
		t.Fatal("disjoint owner and witness pins rejected")
	}
	for j, change := range []func(*lxcnic.NativeGrant){
		func(v *lxcnic.NativeGrant) { v.Permit.Authorities[lxcnic.NativeApprover].Cred.Pid = pub.Peer.Cred.Pid },
		func(v *lxcnic.NativeGrant) { v.Permit.Proposal.Capture.SHA256 = pub.Peer.SHA256 },
		func(v *lxcnic.NativeGrant) { v.Permit.Proposal.CaptureKey = pub.Public },
		func(v *lxcnic.NativeGrant) {
			v.Permit.Proposal.Supervisor.Device = 88
			v.Permit.Proposal.Supervisor.Inode = 89
		},
		func(v *lxcnic.NativeGrant) { v.Permit.Proposal.Assignment.Generation.Owner.Born++ },
		func(v *lxcnic.NativeGrant) { v.Permit.Proposal.Assignment.Generation.Ends[1].NS.Ino++ },
		func(v *lxcnic.NativeGrant) { v.Permit.Proposal.PeerIDs[1]++ },
		func(v *lxcnic.NativeGrant) { v.Permit.Proposal.Assignment.Generation.Owner.Target.Link.PeerMAC = "" },
		func(v *lxcnic.NativeGrant) {
			r := &v.Permit.Proposal.Assignment.Generation.Ends[0].Route
			r.Dev, r.Ino = a.Routes[1].Device, a.Routes[1].Inode
		},
		func(v *lxcnic.NativeGrant) {
			r := &v.Permit.Proposal.Assignment.Generation.Ends[1].Route
			r.Dev, r.Ino = w.socket.Device, w.socket.Inode
		},
	} {
		v := g
		change(&v)
		if match(v, entry) {
			t.Fatal("changed or aliased witness authority", j)
		}
	}
	entry.Keys[0][1]++
	if match(g, entry) {
		t.Fatal("mismatched guardian pins")
	}

	enrollment := NativeGuardianEnrollment{Plan: p, Anchor: a, Baseline: a.measurementBase}
	ready := func() error { t.Fatal("admitted unopened external service"); return nil }
	for _, ctx := range []context.Context{nil, t.Context()} {
		if err := enrollment.Serve(ctx, pub, [32]byte{5}, g, nil, nil, ready); err != errUnwitnessed {
			t.Fatal("incomplete enrollment accepted", err)
		}
	}
}
