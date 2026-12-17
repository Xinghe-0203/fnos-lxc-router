package lxcnic

import (
	"context"
	"time"
)

// The only private controller factory for the signed adapter. Neither the
// inherited target nor round digest is a trust anchor. The child must have
// its OWN authenticated lookup, not a transport sent by its parent.
func (a labAssignment) controller(ctx context.Context, pins labPins, port labPort, t cycleTarget, id [32]byte, catalog storage) (controllerInputs, error) {
	if port.native != nil {
		if ctx == nil {
			port.native.close()
			return controllerInputs{}, ErrNoLabProvider
		}
		context.AfterFunc(ctx, port.native.close)
	}
	o := a.Generation.Owner
	if t != o.Target {
		return controllerInputs{}, ErrReview
	}
	s, err := a.join(ctx, pins, port, controllerInsert, id)
	if err != nil {
		return controllerInputs{}, err
	}
	catalog, err = s.catalogForCustody(ctx, catalog)
	if err != nil {
		return controllerInputs{}, err
	}
	before := switchObservation{t.Intent.Pin, t.Intent.Before, t.Link.Switch}
	read, attach := port.open.isolatedChannel(before, t, controllerInsert)
	if read == nil || attach == nil {
		return controllerInputs{}, ErrReview
	}
	// isolatedCycle remeasures the six-row cut under the exclusive owner
	// before writing its hold, and again after the watch is bound.
	acquire := func(ctx context.Context, actual cycleTarget) (cycleLease, error) {
		// A stale review must not leave a write-ahead marker just because
		// there is no longer time for a fresh SELECT and a full watch.
		const reserve = 4*time.Second + 15*time.Second
		if actual != t || time.Until(s.deadline) <= reserve {
			return cycleLease{}, ErrLease
		}
		if _, err := s.ask(ctx, labQuestion{Action: labAcquire}); err != nil {
			return cycleLease{}, ErrLease
		}
		lease := cycleLease{o.Epoch, func(ctx context.Context) error {
			_, err := s.ask(ctx, labQuestion{Action: labRelease, Watch: s.watch()})
			return err
		}}
		if time.Until(s.deadline) <= reserve {
			return lease, ErrLease
		}
		return lease, nil
	}
	return controllerInputs{catalog: catalog, acquire: acquire, read: read, attach: attach,
		witness: s.witness, bind: s.bind, isolate: s.isolate}, nil
}

// This boundary remains package-private. A separately approved isolation
// provider must supply the actual data planes and pinned identities. No
// production binary constructs one or exports this as a mutation.
func (scope operatorScope) runLab(ctx context.Context, a labAssignment, pins labPins, port labPort) ([32]byte, error) {
	// Caller cancellation alone cannot close the independent supervisor
	// channel before its bounded post-loss withdrawal has finished.
	if port.native != nil {
		defer port.native.close()
	}
	var none [32]byte
	id := a.id(pins)
	if id == none || ctx == nil || ctx.Err() != nil {
		return none, ErrReview
	}
	ctx, cancel := context.WithDeadline(ctx, a.Until)
	defer cancel()
	var s *labSession
	var err error
	if a.Transfer != (vethOVSRef{}) {
		s, err = a.join(ctx, pins, port, supervisorWithdraw, id)
		if err != nil {
			return none, err
		}
		scope.catalog, err = s.catalogForCustody(ctx, scope.catalog)
		if err != nil {
			return none, err
		}
	}
	recheck := func(c context.Context) error {
		probe, err := scope.prepareLab(c, a.Prepared.Receipt)
		if err != nil {
			return err
		}
		if probe != a.Prepared {
			return ErrChanged
		}
		return nil
	}
	if err := recheck(ctx); err != nil {
		return none, err
	}
	if s == nil {
		s, err = a.join(ctx, pins, port, supervisorWithdraw, id)
		if err != nil {
			return none, err
		}
	}
	o := a.Generation.Owner
	capture, err := port.open.captureSupervisor(ctx, o.Target, o.Epoch)
	if err != nil {
		return none, ErrReview
	}
	_, remove := port.open.isolatedChannel(capture.before, o.Target, supervisorWithdraw)
	if remove == nil {
		return none, ErrReview
	}
	in := operatorInputs{round: id, supervisorInputs: supervisorInputs{
		target: o.Target, catalog: scope.catalog, epoch: o.Epoch, read: capture.read,
		witness: s.witness, isolate: s.isolate,
		remove: func(ctx context.Context, g switchGrant) ([]byte, error) {
			raw, err := remove(ctx, g)
			if err != nil || capture.withdrawn(g.order, raw) != nil {
				return nil, ErrPending
			}
			return raw, nil
		},
	}}
	in.review = func(ctx context.Context, r cycleReview) (cycleConsent, error) {
		if recheck(ctx) != nil {
			return cycleConsent{}, ErrReview
		}
		v, err := s.ask(ctx, labQuestion{Action: labReview, Review: operatorReview{Review: r}})
		return v.Consent, err
	}
	in.approve = func(ctx context.Context, r operatorReview) (cycleConsent, error) {
		v, err := s.ask(ctx, labQuestion{Action: labApprove, Review: r})
		if err != nil || recheck(ctx) != nil {
			return cycleConsent{}, ErrReview
		}
		return v.Consent, nil
	}
	in.bind = func(ctx context.Context, w rollbackWatch) error {
		if s.bind(ctx, w) != nil {
			return ErrPending
		}
		return capture.bind(ctx, w)
	}
	evidence, err := scope.supervise(ctx, in)
	if err == nil {
		return none, ErrPending
	}
	if err != ErrPending {
		return none, err
	}
	record, err := capture.finish(evidence)
	if err != nil {
		return none, ErrPending
	}
	// Retaining verified evidence is not another mutation or a retry.
	// Do not let caller cancellation suppress this bounded handoff.
	save, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	want := digest(record)
	got, err := port.retain(save, record)
	if err != nil || got != want || save.Err() != nil {
		return none, ErrPending
	}
	if _, err := s.ask(save, labQuestion{Action: labRetained, Watch: record.Bound.Watch, Evidence: want}); err != nil {
		return none, ErrPending
	}
	return want, ErrPending
}
