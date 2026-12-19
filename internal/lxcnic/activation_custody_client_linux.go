package lxcnic

import (
	"context"
	"crypto/ed25519"
	"os"
	"sync/atomic"
	"time"
)

// These inputs are obtained independently in each service. In particular
// the controller cannot supply a provider, a key, a peer or an assignment
// to the supervisor. Only a round digest crosses their existing pipes.
type custodyApproval struct {
	Assignment  labAssignment
	Keys        labPins
	Round       [32]byte
	Authorities [2]CustodyPeer // original native owner, independent guardian
}

type custodyWorker struct {
	Role    writeRole
	Process CustodyPeer
}

func (a *custodyApproval) permits(w custodyWorker) bool {
	if a == nil || a.Round == [32]byte{} || a.Assignment.id(a.Keys) != a.Round || !a.Assignment.Transfer.usable() ||
		(w.Role != controllerInsert && w.Role != supervisorWithdraw) {
		return false
	}
	owner := a.Assignment.Generation.Owner
	sw := owner.Target.Link.Switch
	actors := [3]CustodyPeer{a.Authorities[0], a.Authorities[1], w.Process}
	for i, p := range actors {
		if !p.configured() || p.Cred.Pid == owner.PID || p.Cred.Pid == sw.PID || sameSwitchObject(p.image(), sw.Executable) {
			return false
		}
		for _, prev := range actors[:i] {
			if prev.Cred.Pid == p.Cred.Pid || prev.SHA256 == p.SHA256 || sameSwitchObject(prev.image(), p.image()) {
				return false
			}
		}
	}
	return true
}

func (a *custodyApproval) matches(w custodyWorker, q VethCustodyQuestion) bool {
	return q.validFrame() && a.permits(w) && q.Role == uint8(w.Role) && q.PID == int(w.Process.Cred.Pid) &&
		q.Round == a.Round && q.Transfer == a.Assignment.Transfer.Digest &&
		q.Generation == digest(a.Assignment.Generation) && q.Until == a.Assignment.Until
}

// One attempt per nonce. A rejected attempt is not removed and an exhausted
// round cannot evict earlier nonces. The caller serializes access.
type custodyNonces map[[32]byte]struct{}

func (seen custodyNonces) take(n [32]byte) bool {
	if _, replay := seen[n]; seen == nil || replay || n == [32]byte{} || len(seen) >= 4096 {
		return false
	}
	seen[n] = struct{}{}
	return true
}

// The same two channels are required until the end of the assignment.
// An unknown reply or changed identity poisons both channels, never just
// the actor that failed. There is no fallback to the fixture callback.
type custodyClient struct {
	approval custodyApproval
	worker   custodyWorker
	links    [2]*CustodyLink
	used     atomic.Bool
}

func (c *custodyClient) close() {
	for _, l := range c.links {
		l.Close()
	}
}

func (c *custodyClient) current() bool {
	if c.worker.Process.Cred.Pid != int32(os.Getpid()) || !c.worker.Process.live() {
		return false
	}
	for i, l := range c.links {
		if l.Peer() != c.approval.Authorities[i] || !l.current(true) {
			return false
		}
	}
	return true
}

func (p *labPort) bindCustody(a labAssignment, pins labPins, role writeRole, id [32]byte) error {
	c := p.native
	if c == nil {
		return nil
	}
	if p.custody != nil || !c.used.CompareAndSwap(false, true) || c.approval.Assignment != a ||
		c.approval.Keys != pins || c.approval.Round != id || c.worker.Role != role || !c.approval.permits(c.worker) ||
		!c.worker.Process.Current() || !c.current() {
		c.close()
		return ErrNoLabProvider
	}
	// Freeze independently provisioned identities and channels before
	// admission. Sharing the labPort never creates another nonce budget.
	bound := &custodyClient{approval: c.approval, worker: c.worker, links: c.links}
	seen := make(custodyNonces)
	var active atomic.Bool
	p.custody = func(ctx context.Context, q VethCustodyQuestion) ([2][ed25519.SignatureSize]byte, error) {
		var none [2][ed25519.SignatureSize]byte
		if !active.CompareAndSwap(false, true) {
			bound.close()
			return none, ErrPending
		}
		defer active.Store(false)
		if ctx == nil || ctx.Err() != nil || !bound.approval.matches(bound.worker, q) || !seen.take(q.Nonce) || !bound.current() {
			bound.close()
			return none, ErrPending
		}
		short, cancel := context.WithTimeout(ctx, min(2*time.Second, time.Until(q.Until)))
		defer cancel()
		var replies [2][ed25519.SignatureSize]byte
		raw, err := q.MarshalBinary()
		h := q.SignatureInput()
		for i, l := range bound.links {
			if err != nil || l.once(short, func(call context.Context) bool {
				return l.send(call, raw) && l.receive(call, replies[i][:]) &&
					ed25519.Verify(pins[i][:], h[:], replies[i][:])
			}) != nil {
				bound.close()
				return none, ErrPending
			}
		}
		if !bound.current() || !q.validFrame() || short.Err() != nil {
			bound.close()
			return none, ErrPending
		}
		return replies, nil
	}
	return nil
}
