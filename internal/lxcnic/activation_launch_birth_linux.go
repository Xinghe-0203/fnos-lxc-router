package lxcnic

import (
	"context"
	"io"
	"os"
	"slices"
	"time"
)

// These types are shared with the separately installed, already trusted
// owner service. They are not accepted as serialized CLI or web requests.
type NativeCreationPlan = vethCreatePlan
type NativeInstance = vethOwner
type NativeCreationReview = vethCreateReview
type NativeCreationConsent = vethCreateConsent
type NativeVacancy = vethVacancyWitness
type NativeCustodyRecord = vethCleanupProposal

type NativeOwnerEnrollment struct {
	Plan               NativeCreationPlan
	Owner              CustodyPeer
	Capture            *CustodyLink
	Init, Root         *os.File
	Namespaces, Routes [2]*os.File
	Current            func(context.Context) (NativeInstance, error)
	Review             func(context.Context, NativeCreationReview) (NativeCreationConsent, error)
	Witness            func(context.Context, NativeCreationReview, [32]byte) (NativeVacancy, error)
	Archive            func(context.Context, NativeCustodyRecord) error
	Contain            func(context.Context, NativeCreationReview) error
}

// Only an authenticated owner of an isolated generation can call this.
// No file, key or process is reconstructed by name. The capture channel is
// one-shot; the six original handles remain owned by the enrolling service
// even on error. The private manager and the FPK do not supply this host.
// A controlled owner built with nativeOwnerPins may omit WorkerSHA256 and
// CaptureKey. Its independently enrolled Capture peer is always required.
// Pinning never replaces the live image, socket, custody or grant checks.
func (e NativeOwnerEnrollment) Serve(ctx context.Context, h NativeOwnerHost) error {
	defer e.Capture.Close()
	if nativeOwnerPins != "" {
		var err error
		h, err = bindOwnerProfile(nativeOwnerPins, nativeTrust, e.Owner, e.Capture.Peer(), h)
		if err != nil {
			return err
		}
	}
	scope := rootOperatorScope()
	p := e.Plan
	pins := decodeNativePins(nativeTrust)
	if ctx == nil || ctx.Err() != nil || !h.ready() || !scope.local(0) || !p.valid() ||
		time.Until(p.Until) <= 20*time.Second || h.PeerIDs != p.PeerIDs || slices.Contains(pins[:], h.CaptureKey) ||
		e.Owner.Cred.Pid != int32(os.Getpid()) || !e.Owner.Current() || e.Capture.Peer() != h.Capture ||
		!h.Capture.Current() || !e.Capture.Current() || !nativeDirectory(nativeRuntime, true).valid() ||
		!nativeDirectory(nativeArchive, true).valid() {
		return ErrNoLabProvider
	}
	// Missing worker, ledger or a stale vault must be found BEFORE the
	// first potentially mutating operation, not only after a birth ACK.
	image, err := pinWorkerImage(h.WorkerSHA256)
	if err != nil {
		return err
	}
	defer image.Close()
	if _, err := scope.prepareLab(ctx, p.Owner.Target.Intent.Approved); err != nil {
		return err
	}
	ledger, err := vethOVSLedger(scope.catalog).lockDirectory()
	if err != nil {
		return err
	}
	names, readErr := ledger.f.Readdirnames(1)
	ledger.close()
	if readErr != io.EOF || len(names) != 0 || ctx.Err() != nil {
		return ErrPending
	}
	src := nativeVethFiles{init: e.Init, root: e.Root, current: e.Current, bound: vethGeneration{
		Owner: p.Owner, Init: p.Init, Root: p.Root, Ends: p.Ends,
	}}
	for i := range src.ends {
		src.ends[i] = vethEndFiles{namespace: e.Namespaces[i], route: e.Routes[i]}
	}
	capture := &nativeVethBirth{authority: vethBirthAuthority{
		Plan: p, Owner: e.Owner, Source: h.Capture, Key: h.CaptureKey,
	}, channel: e.Capture}
	w := vethOwnerWork{birth: capture, review: e.Review, witness: e.Witness, recordProposal: e.Archive, contain: e.Contain}
	if err := w.bindNativeOVS(h); err != nil {
		return err
	}
	_, err = holdNativeVeth(ctx, scope.catalog, p, src, w)
	if err == nil {
		return ErrPending
	}
	return err
}
