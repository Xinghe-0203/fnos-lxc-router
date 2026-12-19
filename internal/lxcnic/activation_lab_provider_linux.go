package lxcnic

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"slices"
	"sync/atomic"
	"time"
)

// No trust anchors are distributed with the manager or FPK. The separate
// enrolled worker must verify independent authorities. In particular a signed
// statement does not make the host isolated: a separately reviewed service
// must already hold this generation and enforce the no-forward guard beyond
// BOTH process lifetimes. Neither process may disarm it.
type labAssignment struct {
	Prepared            labPreparation
	Launch, Containment [32]byte
	Generation          vethGeneration
	Until               time.Time
	Transfer            vethOVSRef `json:",omitzero"`
}

const (
	labOwner = iota
	labGuardian
	labReviewer
	labApprover
	labKeyCount
)

// Pins belong to an independently vetted build, NOT to an incoming
// assignment, a file, an argv value or the responding provider.
type labPins [labKeyCount][ed25519.PublicKeySize]byte

// Do not mistake ctime changes for distinct physical objects. The eight
// custody pins are checked by Generation.valid; neither journal nor either
// switch file can reuse a custody pin or stand in for another role.
func (a labAssignment) separateFiles() bool {
	custody := a.Generation.custodyIDs()
	sw := a.Generation.Owner.Target.Link.Switch
	files := []switchFile{a.Prepared.Catalog, a.Prepared.Vault, sw.Socket, sw.Executable}
	if a.Transfer != (vethOVSRef{}) {
		files = append(files, a.Transfer.Ledger, a.Transfer.Entry)
	}
	var seen [6]vethNode
	for i, f := range files {
		n := vethNode{f.Device, f.Inode}
		if !n.valid() || slices.Contains(custody[:], n) || slices.Contains(seen[:i], n) {
			return false
		}
		seen[i] = n
	}
	return true
}

func (a labAssignment) id(pins labPins) [32]byte {
	var none [32]byte
	o := a.Generation.Owner
	left := time.Until(a.Until)
	if !o.Target.valid() || !a.Generation.valid(o.Target, o.Epoch) ||
		a.Launch == none || a.Containment == none || a.Launch == a.Containment ||
		a.Launch == o.Epoch || a.Containment == o.Epoch || a.Until != a.Until.UTC() ||
		left <= 0 || left > 2*time.Minute || a.Prepared.Receipt != o.Target.Intent.Approved ||
		!a.separateFiles() || (a.Transfer != (vethOVSRef{}) && !a.Transfer.usable()) {
		return none
	}
	for j, k := range pins {
		if k == none {
			return none
		}
		for _, earlier := range pins[:j] {
			if earlier == k {
				return none
			}
		}
	}
	return digest(struct {
		Scope      string
		Assignment labAssignment
		Keys       labPins
	}{"fnos-isolated-operator-assignment/v1", a, pins})
}

type labAction uint8

const (
	labAdmit labAction = iota + 1
	labReview
	labApprove
	labAcquire
	labWitness
	labBind
	labContain
	labRetained
	labRelease // relinquish the handle only, with isolation still enforced
)

// No strings, paths, raw requests or configurable verbs. Both decisions
// cover the exact chosen target. Each assertion also binds the independently
// looked-up assignment, actor, PID and a fresh request nonce.
type labQuestion struct {
	Round    [32]byte
	Role     writeRole
	PID      int
	Action   labAction
	Nonce    [32]byte
	Review   operatorReview
	Watch    rollbackWatch
	Evidence [32]byte
}

type labVerdict struct {
	Question  [32]byte
	Confirmed bool
	Consent   cycleConsent
	Witness   cycleWitness
}

func (v labVerdict) signed() [32]byte {
	return digest(struct {
		Scope    string
		Decision labVerdict
	}{"fnos-isolated-operator-decision/v1", v})
}

// A provider must respect every deadline, preserve the separate sources of
// authority and never retry an uncertain operation. retain must durably
// store and read back the supervisor's own evidence outside both journals.
type labPort struct {
	native  *custodyClient
	open    switchDial
	answer  func(context.Context, labQuestion) (labVerdict, [ed25519.SignatureSize]byte, error)
	retain  func(context.Context, supervisorReadback) ([32]byte, error)
	custody func(context.Context, VethCustodyQuestion) ([2][ed25519.SignatureSize]byte, error)
}

// VethCustodyQuestion is the cross-service request for a fresh, affirmative
// read from both authorities. Only the digest leaves the owning package: a
// service has to look up its own approved transfer and live generation, not
// accept the caller's assertions. The two workers cannot sign this request.
type VethCustodyQuestion struct {
	Round, Nonce, Transfer, Generation [32]byte
	Role                               uint8
	PID                                int
	Until                              time.Time
}

func (q VethCustodyQuestion) SignatureInput() [32]byte {
	return digest(struct {
		Scope string
		Query VethCustodyQuestion
	}{"fnos-veth-custody-query/v1", q})
}

func (s *labSession) confirmCustody(ctx context.Context) bool {
	a := s.assignment
	if ctx == nil || ctx.Err() != nil || s.port.custody == nil || s.id == [32]byte{} ||
		!a.Transfer.usable() || time.Until(s.deadline) <= 0 {
		return false
	}
	deadline := time.Now().Add(2 * time.Second)
	if s.deadline.Before(deadline) {
		deadline = s.deadline
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	q := VethCustodyQuestion{Round: s.id, Transfer: a.Transfer.Digest,
		Generation: digest(a.Generation), Role: uint8(s.role), PID: os.Getpid(), Until: a.Until}
	if _, err := rand.Read(q.Nonce[:]); err != nil || q.Nonce == [32]byte{} || q.PID <= 1 {
		return false
	}
	signatures, err := s.port.custody(ctx, q)
	h := q.SignatureInput()
	return err == nil && ctx.Err() == nil &&
		ed25519.Verify(s.pins[labOwner][:], h[:], signatures[0][:]) &&
		ed25519.Verify(s.pins[labGuardian][:], h[:], signatures[1][:]) && ctx.Err() == nil
}

func (s *labSession) catalogForCustody(ctx context.Context, catalog storage) (storage, error) {
	if catalog.transfer != nil {
		return storage{}, ErrPending
	}
	if s.assignment.Transfer == (vethOVSRef{}) {
		return catalog, nil
	}
	if s.port.custody == nil {
		return storage{}, ErrNoLabProvider
	}
	var state vethOVSState
	var err error
	a := s.assignment
	wantedPID := int32(os.Getpid())
	if s.role == supervisorWithdraw {
		if !s.confirmCustody(ctx) {
			return storage{}, ErrPending
		}
		state, err = claimVethOVSTransfer(ctx, catalog, a, s.id)
	} else {
		wantedPID = int32(os.Getppid())
		state, err = readVethOVSTransfer(catalog, a.Transfer)
	}
	if err != nil || state.Seal.Generation != digest(a.Generation) || state.Seal.Catalog != a.Prepared.Catalog ||
		state.Seal.Vault != a.Prepared.Vault || a.Until.After(state.Seal.Until) ||
		state.Claim.Round != s.id || state.Claim.PID != wantedPID || state.Claim.Until != a.Until ||
		state.Claim.Born == 0 || state.Claim.Born != labProcessBorn(wantedPID) {
		return storage{}, ErrPending
	}
	catalog.transfer = &vethOVSScope{
		assignment: a, state: state, ctx: ctx,
		authorize: func(ctx context.Context) bool {
			return state.Claim.Born == labProcessBorn(wantedPID) && s.confirmCustody(ctx)
		},
	}
	return catalog, nil
}

type labSession struct {
	role       writeRole
	pins       labPins
	assignment labAssignment
	id         [32]byte
	port       labPort
	bound      atomic.Pointer[rollbackWatch]
	binding    atomic.Bool
	deadline   time.Time
}

func (s *labSession) ask(ctx context.Context, q labQuestion) (labVerdict, error) {
	var none labVerdict
	if ctx == nil || ctx.Err() != nil || s.port.answer == nil {
		return none, ErrReview
	}
	// Containment and ending custody must still be requested after expiry.
	if q.Action != labContain && q.Action != labRelease {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, s.deadline)
		defer cancel()
		if ctx.Err() != nil {
			return none, ErrReview
		}
	}
	q.Round, q.Role, q.PID = s.id, s.role, os.Getpid()
	if q.Action != labWitness {
		if _, err := rand.Read(q.Nonce[:]); err != nil {
			return none, ErrReview
		}
	}
	if q.Nonce == [32]byte{} || q.PID <= 1 || s.id == [32]byte{} || (s.role != supervisorWithdraw && s.role != controllerInsert) {
		return none, ErrReview
	}
	want, issuer, err := s.expected(q)
	if err != nil {
		return none, err
	}
	until, ok := ctx.Deadline()
	if !ok || !time.Now().Before(until) {
		return none, ErrReview
	}
	got, sig, err := s.port.answer(ctx, q)
	if err != nil || got != want || ctx.Err() != nil {
		return none, ErrReview
	}
	h := got.signed()
	if !ed25519.Verify(s.pins[issuer][:], h[:], sig[:]) || ctx.Err() != nil || !time.Now().Before(until) {
		return none, ErrReview
	}
	return got, nil
}

// Both ends reconstruct the one admissible verdict. This is not authority
// to sign it: the provisioned service additionally enforces the live
// process, sequence, independent checks, and an explicit decision.
func (s *labSession) expected(q labQuestion) (labVerdict, int, error) {
	var none labVerdict
	issuer := labOwner
	if s.role == supervisorWithdraw {
		issuer = labGuardian
	}
	want := labVerdict{Question: digest(q), Confirmed: true}
	switch q.Action {
	case labApprove, labReview:
		r := q.Review
		if s.role != supervisorWithdraw || r.Review.Target != s.assignment.Generation.Owner.Target ||
			r.Review.Challenge == [32]byte{} {
			return none, -1, ErrReview
		}
		issuer = labReviewer
		challenge := r.Review.Challenge
		if q.Action == labApprove {
			if r.Child <= 1 || r.Child == q.PID || r.Epoch != s.assignment.Generation.Owner.Epoch ||
				r.Challenge == [32]byte{} || r.Challenge == challenge {
				return none, -1, ErrReview
			}
			issuer, challenge = labApprover, r.Challenge
		}
		want.Consent = cycleConsent{Consent{challenge, true, true, true, true}, true}
	case labWitness:
		o := s.assignment.Generation.Owner
		want.Witness = cycleWitness{o.Epoch, q.Nonce, q.Watch.ID, o.Target.Link, true, true, true, true}
	case labAcquire, labRelease:
		if s.role != controllerInsert {
			return none, -1, ErrReview
		}
	case labRetained:
		if s.role != supervisorWithdraw || q.Evidence == [32]byte{} || q.Watch.ID == [32]byte{} || q.Watch != s.watch() {
			return none, -1, ErrReview
		}
	case labAdmit, labBind, labContain:
	default:
		return none, -1, ErrReview
	}

	return want, issuer, nil
}

func (a labAssignment) join(ctx context.Context, pins labPins, port labPort, role writeRole, id [32]byte) (*labSession, error) {
	if id == [32]byte{} || id != a.id(pins) || port.open == nil || port.answer == nil ||
		(role != controllerInsert && role != supervisorWithdraw) ||
		(role == supervisorWithdraw) != (port.retain != nil) {
		return nil, ErrNoLabProvider
	}
	if err := port.bindCustody(a, pins, role, id); err != nil {
		return nil, err
	}
	now := time.Now()
	s := &labSession{role: role, pins: pins, port: port, assignment: a, id: id, deadline: now.Add(a.Until.Sub(now))}
	if _, err := s.ask(ctx, labQuestion{Action: labAdmit}); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *labSession) watch() rollbackWatch {
	if w := s.bound.Load(); w != nil {
		return *w
	}
	return rollbackWatch{}
}

func (s *labSession) witness(ctx context.Context, n [32]byte) (cycleWitness, error) {
	if s.assignment.Transfer != (vethOVSRef{}) && !s.confirmCustody(ctx) {
		return cycleWitness{}, ErrPending
	}
	v, err := s.ask(ctx, labQuestion{Action: labWitness, Nonce: n, Watch: s.watch()})
	return v.Witness, err
}

func (s *labSession) bind(ctx context.Context, w rollbackWatch) error {
	o := s.assignment.Generation.Owner
	h, err := sealActivation(o.Target.Intent)
	if err != nil || w.Plan.Hold != h || w.Plan.Epoch != o.Epoch || w.Plan.Link != o.Target.Link ||
		w.Plan.Until != w.Plan.Until.UTC() || w.Plan.Until.After(s.assignment.Until) || time.Until(w.Plan.Until) <= 0 ||
		time.Until(w.Plan.Until) > 15*time.Second || w.ID == [32]byte{} || w.ID == o.Epoch || w.ID == w.Plan.Approval ||
		w.Plan.Approval == [32]byte{} || w.Plan.Approval == o.Epoch ||
		!s.binding.CompareAndSwap(false, true) {
		return ErrPending
	}
	if _, err = s.ask(ctx, labQuestion{Action: labBind, Watch: w}); err != nil || time.Until(w.Plan.Until) <= 0 {
		return ErrPending
	}
	s.bound.Store(&w)
	return nil
}

func (s *labSession) isolate(ctx context.Context, p rollbackPlan) error {
	w := s.watch()
	// The watch may have failed before either party could acknowledge it.
	w.Plan = p
	_, err := s.ask(ctx, labQuestion{Action: labContain, Watch: w})
	return err
}
