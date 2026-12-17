package ovscontain

import (
	"context"
	"crypto/ed25519"
	"net"
	"os"
	"slices"

	"fnos-router/internal/lxcnic"
)

// Inputs belong to the enrolled guardian, in its own process. They are
// not paths, values received from a worker, or a request to open a device.
type NativePlan = plan
type NativeMeasurementAnchor = measurementAnchor
type NativeManagementBase = measurementBase
type NativeMeasuredDevice = measurementDevice
type NativeObject = node

// The original fence witness stays distinct from the capture service
// and from all four launch services; no key is read from this connection.
type NativeMeasurementWitness struct {
	Policy, Public [32]byte
	Roles          [4][32]byte
	Peer           lxcnic.CustodyPeer
	Socket         NativeObject
	Connection     *net.UnixConn
}

func (w NativeMeasurementWitness) private() measurementWitness {
	return measurementWitness{policy: w.Policy, public: w.Public, roles: w.Roles, peer: w.Peer, socket: w.Socket, conn: w.Connection}
}

// Fence binds a plan to this specific independent witness. A nonzero
// hash is not an authorization; runtime reads require fresh signatures.
func (w NativeMeasurementWitness) Fence() [32]byte { return w.private().fence() }

type NativeGuardianEnrollment struct {
	Plan                                    NativePlan
	Baseline                                NativeManagementBase
	Anchor                                  NativeMeasurementAnchor
	Namespace, Device, FilterSocket         *os.File
	Peer, Local, Uplink, Master, Management *os.File
	Guest, Init, Resolver                   *os.File
	Routes                                  [2]*os.File
	Ledger                                  *os.File
}

// The captured instance, peer and both namespaces must be the ones
// independently observed by the owner. The route sockets, in contrast,
// must NOT share the owner's receive queues. The policy authority cannot
// double as the capture service, operator, reviewer, approver or guardian.
func measuredIsolationRoles(p plan, a measurementAnchor, w measurementWitness, grant lxcnic.NativeGrant, e custodyEntry) bool {
	r := grant.Permit
	proposal := r.Proposal
	g := proposal.Assignment.Generation
	o := g.Owner
	link := o.Target.Link
	i := o.Target.Intent.Pin
	if !a.valid(p) || a.ProbeIPv4 != [4]byte{} || a.ProbePrefix != 0 || e.Keys != w.roles || w.public == proposal.CaptureKey || w.fence() != p.Fence ||
		p.Socket == w.socket || slices.Contains(a.Routes[:], w.socket) ||
		w.peer.Cred.Pid == o.PID || w.peer.Cred.Pid == link.Switch.PID ||
		w.peer.Device == link.Switch.Executable.Device && w.peer.Inode == link.Switch.Executable.Inode ||
		a.PID != o.PID || a.Born != o.Born || a.NSID != proposal.PeerIDs || a.Init != (node{g.Init.Dev, g.Init.Ino}) ||
		a.GuestNS != (node{g.Ends[1].NS.Dev, g.Ends[1].NS.Ino}) || a.Peer.ID != (node{g.Ends[1].Device.Dev, g.Ends[1].Device.Ino}) ||
		a.Peer.Name != link.PeerName || a.Peer.MAC != link.PeerMAC || a.Local.Name != i.Local.Name || a.Uplink.Name != i.Uplink.Name ||
		a.Local.MAC != i.Local.MAC || a.Uplink.MAC != i.Uplink.MAC {
		return false
	}
	actors := append(r.Authorities[:], proposal.Supervisor, proposal.Capture)
	for _, actor := range actors {
		if actor.Cred.Pid == w.peer.Cred.Pid || actor.SHA256 == w.peer.SHA256 ||
			actor.Device == w.peer.Device && actor.Inode == w.peer.Inode {
			return false
		}
	}
	for _, end := range g.Ends {
		socket := node{end.Route.Dev, end.Route.Ino}
		if socket == w.socket || socket == p.Socket || slices.Contains(a.Routes[:], socket) {
			return false
		}
	}
	return true
}

// Only an explicitly authorized host service starts its own kernel guard.
// The sole mutation here is the one original, independently supervised
// ingress+egress DROP. Closing this service never lifts an existing guard.
func serveMeasuredNativeOVS(ctx context.Context, p plan, obs *measurementPins, witness measurementWitness,
	challenge [32]byte, grant lxcnic.NativeGrant, dir *os.File, key ed25519.PrivateKey,
	decide lxcnic.NativeDecider, ready func() error) error {
	if ctx == nil || ctx.Err() != nil || obs == nil || challenge == [32]byte{} ||
		dir == nil || len(key) != ed25519.PrivateKeySize || decide == nil || ready == nil {
		return errUnwitnessed
	}
	e, err := p.nativeEntry(grant)
	if err != nil || !measuredIsolationRoles(p, obs.anchor, witness, grant, e) ||
		!(custodyLedger{dir, e.Ledger}).hold(func(int) bool { return true }) ||
		[32]byte(key[:32]) == [32]byte{} || [32]byte(key[32:]) != e.Keys[1] {
		return errUnwitnessed
	}
	checked := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	same := checked.Equal(key)
	clear(checked)
	if !same {
		return errUnwitnessed
	}
	g, err := newMeasuredGuard(ctx, p, obs, witness)
	if err != nil {
		return errUnwitnessed
	}
	if _, err := g.arm(ctx, challenge); err != nil {
		return errUnwitnessed
	}
	return g.serveNativeOVS(ctx, grant, dir, key, decide, ready)
}

// Serve consumes the original descriptor set and borrows the guardian
// key for just this invocation. The host retains all ownership and its
// containment obligation even on timeout, crash or an ambiguous ACK.
func (e NativeGuardianEnrollment) Serve(ctx context.Context, w NativeMeasurementWitness, challenge [32]byte,
	grant lxcnic.NativeGrant, key ed25519.PrivateKey, decide lxcnic.NativeDecider, ready func() error) error {
	anchor := e.Anchor
	anchor.measurementBase = e.Baseline
	obs := &measurementPins{anchor: anchor, original: pins{e.Namespace, e.Device, e.FilterSocket},
		peer: e.Peer, local: e.Local, uplink: e.Uplink, master: e.Master, manager: e.Management,
		guest: e.Guest, init: e.Init, resolver: e.Resolver, routes: e.Routes}
	return serveMeasuredNativeOVS(ctx, e.Plan, obs, w.private(), challenge, grant, e.Ledger, key, decide, ready)
}
