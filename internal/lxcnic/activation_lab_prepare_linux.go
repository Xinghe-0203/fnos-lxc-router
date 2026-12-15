package lxcnic

import (
	"context"
	"errors"
)

// No authenticated isolation service or preapproved trust anchors are
// distributed with this project. This is a blocker, not a warning or an
// option to bypass the independent owner.
var ErrNoLabProvider = errors.New("缺少经独立核准的隔离提供方与信任锚；禁止接入或撤回")

// Only an in-process handoff. Neither a printed status nor the detached
// profile digest can be imported as a review, a lease or a live capability.
type labPreparation struct {
	Receipt        Receipt
	Catalog, Vault switchFile
}

func (s operatorScope) prepareLab(ctx context.Context, receipt Receipt) (labPreparation, error) {
	var none labPreparation
	if ctx == nil || ctx.Err() != nil || !s.local(0) || !validID(receipt.ID) || receipt.Phase != Staged ||
		receipt.Revision < 4 || receipt.Revision%2 != 0 || receipt.Digest == [32]byte{} {
		return none, ErrReview
	}
	// Both the regular catalog and the independent vault use the existing
	// private-directory checks, including all unresolved-operation markers.
	snap, err := s.snapshot(receipt, nil)
	if err != nil {
		return none, err
	}
	if ctx.Err() != nil {
		return none, ErrReview
	}
	return labPreparation{receipt, switchIdentity(snap.catalog), switchIdentity(snap.vault)}, nil
}

// CheckOVSLab is a read-only, local eligibility check, not a launcher.
// The CLI has no provider parameter and cannot reach the private operator.
// Even an exact profile and empty vault never return success.
func CheckOVSLab(ctx context.Context, receipt Receipt) error {
	scope := rootOperatorScope()
	if ctx == nil || ctx.Err() != nil {
		return ErrReview
	}
	before, ok := currentManagementProcess()
	if !ok {
		return ErrReview
	}
	if _, err := scope.prepareLab(ctx, receipt); err != nil {
		return err
	}
	after, ok := currentManagementProcess()
	if !ok || before != after || ctx.Err() != nil {
		return ErrReview
	}
	return ErrNoLabProvider
}
