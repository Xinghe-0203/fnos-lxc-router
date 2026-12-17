package lxcnic

import (
	"context"
	"os"
	"time"
)

// Only the supervisor has a withdrawal adapter. The controller's isolated
// owner must independently bind the watch and signal containment on failure.
type controllerInputs struct {
	catalog storage
	acquire func(context.Context, cycleTarget) (cycleLease, error)
	witness func(context.Context, [32]byte) (cycleWitness, error)
	read    cycleReader
	attach  cycleWriter
	bind    func(context.Context, rollbackWatch) error
	isolate func(context.Context, rollbackPlan) error
}

type controllerFactory func(context.Context, cycleTarget, [32]byte) (controllerInputs, error)

// The private bootstrap returns without an acknowledgement on refusal. Its
// caller must exit normally on refusal: an abnormal Wait result is reserved
// for an actual process loss, not a protocol error or an incomplete round.
func (scope operatorScope) controller(ctx context.Context, args []string, prepare controllerFactory) {
	parent := os.Getppid()
	cwd, err := os.Getwd()
	catalog := scope.catalog
	if err != nil || cwd != catalog.dir || ctx == nil || ctx.Err() != nil || prepare == nil ||
		len(args) != 1 || args[0] != controllerArg || parent <= 1 || !scope.local(parent) {
		return
	}
	pipe, err := inheritedControllerPipe(catalog.owner)
	if err != nil {
		return
	}
	defer pipe.close()
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	start, err := receiveOperator[operatorStart](ctx, pipe, "begin")
	if err != nil || start.Parent != parent || start.Child != os.Getpid() || !start.Target.valid() || !scope.local(parent) {
		return
	}
	in, err := prepare(ctx, start.Target, start.Round)
	if err != nil || in.bind == nil || in.isolate == nil || in.witness == nil {
		return
	}
	if in.catalog != (storage{}) {
		if in.catalog.dir != catalog.dir || in.catalog.owner != catalog.owner ||
			(in.catalog.transfer != nil && start.Round == [32]byte{}) {
			return
		}
		catalog = in.catalog
	}
	c := isolatedCycle{read: in.read, attach: in.attach, acquire: in.acquire}
	c.witness = func(ctx context.Context, nonce [32]byte) (cycleWitness, error) {
		w, err := in.witness(ctx, nonce)
		if err != nil || !scope.local(parent) {
			return cycleWitness{}, ErrPending
		}
		return w, nil
	}
	c.review = func(ctx context.Context, r cycleReview) (cycleConsent, error) {
		if sendOperator(ctx, pipe, "review", r) != nil {
			return cycleConsent{}, ErrReview
		}
		return receiveOperator[cycleConsent](ctx, pipe, "consent")
	}
	c.recovery.isolate = in.isolate
	c.recovery.arm = func(ctx context.Context, p rollbackPlan) (rollbackWatch, error) {
		if sendOperator(ctx, pipe, "arm", p) != nil {
			return rollbackWatch{}, ErrPending
		}
		watch, err := receiveOperator[rollbackWatch](ctx, pipe, "watch")
		if err != nil || watch.Plan != p || watch.ID == [32]byte{} || watch.ID == p.Epoch || watch.ID == p.Approval ||
			!scope.local(parent) || in.bind(ctx, watch) != nil {
			return rollbackWatch{}, ErrPending
		}
		return watch, nil
	}
	c.recovery.pin = func(ctx context.Context, b guardedRows, raw string) (guardedRows, error) {
		if sendOperator(ctx, pipe, "pin", operatorPin{b, []byte(raw)}) != nil {
			return guardedRows{}, ErrPending
		}
		return receiveOperator[guardedRows](ctx, pipe, "pinned")
	}
	c.recovery.remove = func(ctx context.Context, b guardedRows, w withdrawalProposal) ([]byte, error) {
		if sendOperator(ctx, pipe, "withdraw", operatorWithdrawal{b, w}) != nil {
			return nil, ErrPending
		}
		return receiveOperator[[]byte](ctx, pipe, "reply")
	}
	proof, err := c.run(ctx, catalog, start.Target)
	if err == ErrPending && proof != [32]byte{} && scope.local(parent) {
		_ = sendOperator(ctx, pipe, "pending", proof)
	}
}
