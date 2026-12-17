package lxcnic

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"syscall"
	"time"
)

// Custody uses its original, fixed 149/64-byte protocol. Decisions have
// distinct channels and canonical frames; they cannot solicit arbitrary
// signatures on the custody lane (or vice versa).
type nativeReply struct {
	Verdict   labVerdict
	Signature [ed25519.SignatureSize]byte
}

func (l *CustodyLink) getDecision(ctx context.Context, out any) bool {
	payload := make([]byte, operatorFrameLimit)
	oob := make([]byte, syscall.CmsgSpace(syscall.SizeofUcred))
	n, m, flags, _, err := l.state.conn.ReadMsgUnix(payload, oob)
	return m >= 0 && m <= len(oob) && custodySender(oob[:m], flags, l.Peer().Cred) &&
		err == nil && n > 0 && n <= len(payload) && nativeCanonical(payload[:n], out) &&
		l.current(true) && ctx.Err() == nil
}

func (l *CustodyLink) sendDecision(ctx context.Context, v any) bool {
	b, err := json.Marshal(v)
	return err == nil && len(b) <= operatorFrameLimit && l.send(ctx, b)
}

func (role NativeAuthority) budget(a labAssignment) time.Duration {
	if role == NativeReviewer || role == NativeApprover {
		return min(90*time.Second, time.Until(a.Until)-20*time.Second)
	}
	return 2 * time.Second
}

func nativeIssuer(q labQuestion) NativeAuthority {
	switch q.Action {
	case labReview:
		return NativeReviewer
	case labApprove:
		return NativeApprover
	}
	if q.Role == controllerInsert {
		return NativeOwner
	}
	return NativeGuardian
}

type nativeDecisionState struct {
	permit                              NativePermit
	actor                               NativeAuthority
	session                             labSession
	used                                custodyNonces
	admitted, acquired, contained, done bool
}

func (d *nativeDecisionState) bind(q labQuestion) bool {
	o := d.session.assignment.Generation.Owner
	w := q.Watch
	if d.session.watch() != (rollbackWatch{}) || w.Plan.Epoch != o.Epoch ||
		w.Plan.Until.After(d.session.assignment.Until) {
		return false
	}
	_, err := (switchOrder{watch: w}).transaction(o.Target, controllerInsert)
	if err != nil {
		return false
	}
	d.session.bound.Store(&w)
	return true
}

// A rejected turn is terminal for the channel. Admission and acquiring the
// owner are separate: neither can be replayed as another insertion. Loss of
// a controller does not cause the supervisor to change its role or watch.
func (d *nativeDecisionState) request(q labQuestion, worker, child CustodyPeer) (NativeDecision, error) {
	var none NativeDecision
	s := &d.session
	if d.done || q.PID <= 1 || q.PID != int(worker.Cred.Pid) || q.Round != s.id || s.id == [32]byte{} ||
		q.Role != s.role || q.Role != controllerInsert && q.Role != supervisorWithdraw ||
		(q.Role == controllerInsert && worker != child) ||
		(q.Role == supervisorWithdraw && worker != d.permit.Proposal.Supervisor) ||
		s.assignment != d.permit.Proposal.Assignment || q.Action != labRetained && q.Evidence != [32]byte{} ||
		q.Action != labReview && q.Action != labApprove && q.Review != (operatorReview{}) ||
		nativeIssuer(q) != d.actor || !d.used.take(q.Nonce) {
		return none, ErrReview
	}
	v, issuer, err := s.expected(q)
	if err != nil || issuer != int(d.actor) {
		return none, ErrReview
	}
	switch q.Action {
	case labReview, labApprove:
		if child.Cred.Pid <= 1 || q.Watch != (rollbackWatch{}) ||
			q.Action == labReview && q.Review != (operatorReview{Review: q.Review.Review}) ||
			q.Action == labApprove && q.Review.Child != int(child.Cred.Pid) {
			return none, ErrReview
		}
		d.done = true
	case labAdmit:
		if d.admitted || q.Watch != (rollbackWatch{}) {
			return none, ErrReview
		}
		d.admitted = true
	case labAcquire:
		if !d.admitted || d.acquired || q.Watch != (rollbackWatch{}) {
			return none, ErrReview
		}
		d.acquired = true
	default:
		if !d.admitted || q.Role == controllerInsert && !d.acquired {
			return none, ErrReview
		}
		switch q.Action {
		case labBind:
			if d.contained || !d.bind(q) {
				return none, ErrReview
			}
		case labContain:
			// A failed bind may leave no ID. Containment is a signal
			// only; it never clears the original guard or releases a lease.
			if d.contained || (s.watch() != (rollbackWatch{}) && q.Watch != s.watch()) ||
				q.Watch.Plan.Epoch != s.assignment.Generation.Owner.Epoch ||
				q.Watch.Plan.Link != s.assignment.Generation.Owner.Target.Link {
				return none, ErrReview
			}
			d.contained = true
		case labRelease:
			if q.Watch != s.watch() {
				return none, ErrReview
			}
			d.done = true
		case labWitness:
			if q.Watch != s.watch() {
				return none, ErrReview
			}
		case labRetained:
			if !d.contained || !d.permit.archived(q) {
				return none, ErrReview
			}
			d.done = true
		default:
			return none, ErrReview
		}
	}
	return NativeDecision{d.permit, d.actor, worker, child, q, v}, nil
}

func (s *nativeServer) decision(ctx context.Context, l *CustodyLink) error {
	a := s.permit.Proposal.Assignment
	return l.turn(ctx, s.actor.budget(a), func(call context.Context) bool {
		var q labQuestion
		if !l.getDecision(call, &q) || !s.permit.live() {
			return false
		}
		if s.actor == NativeReviewer || s.actor == NativeApprover {
			// The controller was not born when this review channel was
			// established. Resolve the original process, never q.Review.Child.
			if !s.resolveChild() {
				return false
			}
		}
		d, err := s.state.request(q, l.Peer(), s.child)
		if err != nil || call.Err() != nil {
			return false
		}
		live := func() bool {
			return call.Err() == nil && l.current(true) && s.permit.live() &&
				(s.actor == NativeGuardian || custodyChild(s.permit.Proposal.Supervisor, s.child))
		}
		if !live() {
			return false
		}
		signature, err := s.decide(call, d)
		h := d.SignatureInput()
		if err != nil || !ed25519.Verify(s.state.session.pins[s.actor][:], h[:], signature[:]) || !live() {
			return false
		}
		return l.sendDecision(call, nativeReply{d.Verdict, signature})
	})
}
