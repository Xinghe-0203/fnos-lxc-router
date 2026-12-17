package ovscontain

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"os"

	"fnos-router/internal/lxcnic"
)

// Verify the entire independently supplied plan, not a reconstructed
// management claim or a policy copied from a worker. Reconcile only
// identities the two trust domains MUST share.
func (p plan) nativeEntry(grant lxcnic.NativeGrant) (custodyEntry, error) {
	var none custodyEntry
	keys, id, generation, err := grant.Verify()
	if err != nil || !p.valid() {
		return none, errUnwitnessed
	}
	r := grant.Permit
	a := r.Proposal.Assignment
	owner := a.Generation.Owner
	k := owner.Target.Link
	i := owner.Target.Intent
	end := a.Generation.Ends[0]
	raw, e := json.Marshal(p)
	if e != nil || r.GuardPlan != sha256.Sum256(raw) || p.Epoch != owner.Epoch || p.Generation != generation ||
		p.Fence != a.Containment || p.Baseline != k.Baseline || p.Attempt != i.Attempt || p.device() != k.HostName ||
		p.Namespace != (node{end.NS.Dev, end.NS.Ino}) || p.Device != (node{end.Device.Dev, end.Device.Ino}) ||
		p.Index != k.HostIndex || p.Peer != k.PeerIndex || p.MTU != k.MTU || p.MAC != k.HostMAC ||
		p.LocalBridge != i.Pin.Local.IfIndex || p.Uplink != i.Pin.Uplink.IfIndex {
		return none, errUnwitnessed
	}
	entry := custodyEntry{
		Round: id, Transfer: a.Transfer.Digest, Until: a.Until, Plan: p,
		Ledger:   node{r.GuardLedger.Dev, r.GuardLedger.Ino},
		Guardian: r.Authorities[lxcnic.NativeGuardian], Owner: r.Authorities[lxcnic.NativeOwner],
		Supervisor: r.Proposal.Supervisor, Keys: keys,
	}
	if !entry.valid() || entry.Guardian.Cred.Pid != int32(os.Getpid()) {
		return none, errUnwitnessed
	}
	return entry, nil
}

// The guardian remains a separate key holder. Its original guard is
// armed before this call, never by a worker request. The same serialized
// event loop owns both the authenticated child launch event and lookups.
func (g *guard) serveNativeOVS(ctx context.Context, grant lxcnic.NativeGrant, dir *os.File, key ed25519.PrivateKey,
	decide lxcnic.NativeDecider, ready func() error) error {
	if g == nil || ctx == nil || ctx.Err() != nil || decide == nil || ready == nil {
		return errUnwitnessed
	}
	e, err := g.want.nativeEntry(grant)
	if err != nil {
		return errUnwitnessed
	}
	var child lxcnic.CustodyPeer
	lookup := func(c context.Context) (custodySnapshot, error) {
		if c.Err() != nil {
			return custodySnapshot{}, errUnwitnessed
		}
		return custodySnapshot{e, child}, nil
	}
	auth, err := g.bindCustody(ctx, lookup, dir, key)
	if err != nil {
		return errUnwitnessed
	}
	defer auth.close()
	add := func(peer lxcnic.CustodyPeer) error {
		if child != (lxcnic.CustodyPeer{}) || !(custodySnapshot{e, peer}).valid() ||
			!peer.Current() || !childOf(peer, e.Supervisor) {
			return errUnwitnessed
		}
		child = peer
		return nil
	}
	guarded := func(c context.Context, d lxcnic.NativeDecision) ([ed25519.SignatureSize]byte, error) {
		var none [ed25519.SignatureSize]byte
		if d.Permit != grant.Permit || d.Authority != lxcnic.NativeGuardian ||
			d.Worker != e.Supervisor || d.Controller != child || d.Question.Round != e.Round ||
			!g.mu.TryLock() {
			return none, errUnwitnessed
		}
		defer g.mu.Unlock()
		id := d.SignatureInput()
		if g.issuer != auth || len(auth.key) != ed25519.PrivateKeySize || !g.live || !g.stable(c) ||
			!auth.ledger.consume(c, d.Question.Nonce, id) {
			return none, errUnwitnessed
		}
		// A decision is distinct from a custody proof. Independently
		// re-measure the original guard on both sides of this decision.
		observe := func(phase byte) bool {
			challenge := sha256.Sum256(append(append([]byte("fnos-guard-decision/v1\x00"), id[:]...), phase))
			before := g.bound
			result, e2 := g.runLocked(c, challenge, false)
			return e2 == nil && result == (observation{e.Plan, challenge, before})
		}
		if !observe(0) {
			return none, errUnwitnessed
		}
		sig, err := decide(c, d)
		if err != nil || !ed25519.Verify(e.Keys[1][:], id[:], sig[:]) || !observe(1) {
			return none, errUnwitnessed
		}
		return sig, nil
	}
	return lxcnic.ServeNativeGuardian(ctx, grant, add, auth.answer, guarded, ready)
}
