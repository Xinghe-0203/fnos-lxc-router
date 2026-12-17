package lxcnic

import (
	"context"
	"crypto/ed25519"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Kept inside the actual owner's original offer. It is never serialized or
// recoverable from a ledger; only a single responder can consume an offer.
type custodyRead func() (vethOVSState, bool)
type custodyScope struct {
	life context.Context
	use  func(context.Context, func(context.Context, custodyRead) bool) bool
	used atomic.Bool
}

// The signing operation belongs to an independently approved owner service,
// not either worker. No private key or generic signing API is supplied here.
type ownerDecision func(context.Context, [32]byte) ([ed25519.SignatureSize]byte, error)
type custodyOwner struct {
	approval               custodyApproval
	offer                  vethTransferOffer
	supervisor, controller *CustodyLink
	sign                   ownerDecision
	seen                   custodyNonces
	claimedState           *vethOVSState
	deadline               time.Time
	active, failed         atomic.Bool
}

func (a *custodyApproval) agrees(offer vethTransferOffer) bool {
	x := a.Assignment
	return offer.Ref == x.Transfer && offer.Prepared == x.Prepared && offer.Generation == x.Generation &&
		offer.Guard == x.Containment && !x.Until.After(offer.Until) && offer.Current != nil &&
		offer.guarded != nil && offer.guarded.use != nil && offer.guarded.life != nil && offer.guarded.life.Err() == nil
}

// All caller inputs here are private to the original owner. In particular
// the supervisor pin must predate the first question and cannot be taken
// from an incoming PID, request or the peer credential observed on the wire.
func (o vethTransferOffer) newResponder(ctx context.Context, a custodyApproval, supervisor CustodyPeer, link *CustodyLink, sign ownerDecision) (*custodyOwner, error) {
	if ctx == nil || ctx.Err() != nil || sign == nil || !a.agrees(o) || !a.permits(custodyWorker{supervisorWithdraw, supervisor}) ||
		a.Authorities[labOwner].Cred.Pid != int32(os.Getpid()) || link.Peer() != supervisor || !link.Current() ||
		!a.Authorities[labOwner].Current() || !a.Authorities[labGuardian].Current() || !o.Current(ctx) ||
		!o.guarded.used.CompareAndSwap(false, true) {
		link.Close()
		return nil, ErrPending
	}
	context.AfterFunc(o.guarded.life, link.Close)
	now := time.Now()
	return &custodyOwner{approval: a, offer: o, supervisor: link, sign: sign, seen: make(custodyNonces), deadline: now.Add(a.Assignment.Until.Sub(now))}, nil
}

// The controller does not yet exist when the supervisor claims custody and
// may be dead when the supervisor next asks. Never condition the supervisor's
// own proof on the continued existence of the failed child.
func custodyChild(parent, child CustodyPeer) bool {
	if parent.Cred.Pid == child.Cred.Pid || child.Born < parent.Born || child.image() != parent.image() ||
		child.SHA256 != parent.SHA256 || !parent.live() || !child.live() {
		return false
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(int(child.Cred.Pid)) + "/stat")
	i := strings.LastIndex(string(b), ") ")
	if err != nil || len(b) > 4096 || i < 0 || switchStart(child.Cred.Pid, string(b)) != child.Born {
		return false
	}
	fields := strings.Fields(string(b[i+2:]))
	return fields[1] == strconv.Itoa(int(parent.Cred.Pid)) && parent.live() && child.live()
}

// Invoke once on the owner's independently authenticated launch event.
// A worker cannot introduce its own pin or switch to another connection.
func (s *custodyOwner) addController(pin CustodyPeer, link *CustodyLink) error {
	if s == nil || !s.active.CompareAndSwap(false, true) {
		link.Close()
		return ErrPending
	}
	defer s.active.Store(false)
	if s.failed.Load() || s.offer.guarded == nil || s.offer.guarded.life.Err() != nil || len(s.seen) == 0 || s.controller != nil || !s.supervisor.Current() ||
		!s.approval.permits(custodyWorker{controllerInsert, pin}) || !time.Now().Before(s.deadline) ||
		link.Peer() != pin || !link.Current() || !custodyChild(s.supervisor.Peer(), pin) {
		link.Close()
		return ErrPending
	}
	context.AfterFunc(s.offer.guarded.life, link.Close)
	s.controller = link
	return nil
}

func (s *custodyOwner) claimed(state vethOVSState, w custodyWorker) bool {
	if len(s.seen) == 0 {
		return w.Role == supervisorWithdraw && state.Claim == (vethOVSClaim{}) && state.ClaimEntry == (switchFile{}) &&
			state.Directory == s.offer.Ref.Ledger
	}
	p := s.supervisor.Peer()
	a := s.approval.Assignment
	want := vethOVSClaim{vethOVSClaimSchema, a.Transfer.Digest, s.approval.Round, digest(a.Generation), p.Cred.Pid, p.Born, a.Until}
	if state.Claim != want || !sameSwitchObject(state.Directory, a.Transfer.Ledger) ||
		state.ClaimEntry.Device != state.Directory.Device || state.ClaimEntry.Inode == 0 ||
		sameSwitchObject(state.ClaimEntry, a.Transfer.Entry) || sameSwitchObject(state.ClaimEntry, state.Directory) {
		return false
	}
	// Pin the first consumed cut including inode/ctime. Replacing the claim
	// with an identical payload does not let the owner sign for it again.
	if s.claimedState == nil {
		s.claimedState = &state
	}
	return *s.claimedState == state
}

func (s *custodyOwner) live(w custodyWorker) bool {
	return !s.failed.Load() && time.Now().Before(s.deadline) && s.approval.Authorities[labOwner].Cred.Pid == int32(os.Getpid()) &&
		s.approval.Authorities[labOwner].live() && s.approval.Authorities[labGuardian].live() &&
		s.supervisor.Current() && (w.Role == supervisorWithdraw || custodyChild(s.supervisor.Peer(), w.Process))
}

// Dispatch one readiness event. Hold the owner's original lock across both
// observations, the decision, its public-key verification and packet send.
// Never issue another response if delivery or generation is uncertain.
func (s *custodyOwner) answer(ctx context.Context, link *CustodyLink) error {
	if s == nil || !s.active.CompareAndSwap(false, true) {
		return ErrPending
	}
	defer s.active.Store(false)
	w := custodyWorker{supervisorWithdraw, link.Peer()}
	if link != nil && link == s.controller {
		w.Role = controllerInsert
	}
	if ctx == nil || ctx.Err() != nil || link == nil || (link != s.supervisor && link != s.controller) ||
		!s.approval.permits(w) || !s.live(w) {
		return ErrPending
	}
	bounded, cancel := context.WithDeadline(ctx, s.deadline)
	defer cancel()
	ok := s.offer.guarded.use(bounded, func(call context.Context, read custodyRead) bool {
		return link.Answer(call, func(decision context.Context, q VethCustodyQuestion) ([ed25519.SignatureSize]byte, error) {
			var none [ed25519.SignatureSize]byte
			state, current := read()
			if !current || !s.approval.matches(w, q) || !s.claimed(state, w) || !s.seen.take(q.Nonce) ||
				!s.live(w) || decision.Err() != nil {
				return none, ErrPending
			}
			h := q.SignatureInput()
			sig, err := s.sign(decision, h)
			after, current := read()
			if err != nil || !current || after != state || !s.live(w) || decision.Err() != nil ||
				!ed25519.Verify(s.approval.Keys[labOwner][:], h[:], sig[:]) {
				return none, ErrPending
			}
			return sig, nil
		}) == nil
	})
	if !ok {
		s.failed.Store(true)
		s.supervisor.Close()
		s.controller.Close()
		return ErrPending
	}
	return nil
}
