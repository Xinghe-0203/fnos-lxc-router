package lxcnic

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const (
	vethOVSRecord      = "birth.json"
	vethOVSSchema      = "fnos-native-veth-ovs-handoff/v1"
	vethOVSClaimFile   = "claimed.json"
	vethOVSClaimSchema = "fnos-native-veth-ovs-claim/v1"
)

// The ledger is a separate, privately provisioned, one-round directory.
// Neither actor creates it, empties it or shares its supervisor journal.
// A sealed offer is not authority to reopen the catalog after a restart.
func vethOVSLedger(catalog storage) storage {
	return storage{dir: filepath.Join(filepath.Dir(catalog.dir), ".fnos-lxc-veth-handoff"), owner: catalog.owner}
}

type vethOVSRef struct {
	Ledger, Entry switchFile
	Digest        [32]byte
}

type vethOVSSeal struct {
	Schema                 string
	Catalog, Marker, Vault switchFile
	Receipt                vethCreateReceipt
	Generation, Evidence   [32]byte
	Records                [32]byte
	Until                  time.Time
}

type vethTransferOffer struct {
	Ref        vethOVSRef
	Prepared   labPreparation
	Generation vethGeneration
	Guard      [32]byte
	Until      time.Time
	// The independent owner may answer a fresh custody question only while
	// this function confirms its original, live, quarantined objects.
	Current func(context.Context) bool
	// Fresh evidence and replies share the original owner lifetime and lock.
	guarded *custodyScope
}

func (r vethOVSRef) usable() bool {
	return r.Digest != [32]byte{} && r.Ledger.Device != 0 && r.Ledger.Inode != 0 &&
		r.Entry.Device == r.Ledger.Device && r.Entry.Inode != 0 && r.Entry.Inode != r.Ledger.Inode
}

func sameSwitchObject(a, b switchFile) bool {
	return a.Device == b.Device && a.Inode == b.Inode
}

// Issue only while the creator still holds its original catalog lock and
// marker descriptor, after all detached readbacks. Only private local
// filesystem state is written, never an OVS transaction or a usable IP.
func writeVethOVSTransfer(ctx context.Context, d *lockedDir, f *vethCreateFence, b vethCleanupProposal) (vethTransferOffer, error) {
	var none vethTransferOffer
	if ctx.Err() != nil || d.hold != vethCreatePendingName || f == nil || !f.stable() ||
		!b.Birth.valid(b.Plan, b.Birth.Receipt) || b.Birth.Receipt.Hold != f.digest ||
		b.Birth.Receipt.Ack == [32]byte{} || time.Until(b.Plan.Until) <= 0 {
		return none, ErrPending
	}
	profile := b.Plan.Owner.Target.Intent.Saved
	cat, err := d.f.Stat()
	marker, markErr := f.file.Stat()
	if err != nil || markErr != nil || !sameProfile(d, cat, profile) {
		return none, ErrPending
	}
	vault, err := (supervisorInputs{catalog: d.storage}).privateVault().lock()
	if err != nil {
		return none, ErrPending
	}
	defer vault.close()
	v, err := vault.f.Stat()
	if err != nil || len(vault.records) != 0 || os.SameFile(cat, v) || !vault.sameActivationCatalog() {
		return none, ErrPending
	}
	ledger, err := vethOVSLedger(d.storage).lockDirectory()
	if err != nil {
		return none, ErrPending
	}
	defer ledger.close()
	names, err := ledger.f.Readdirnames(1)
	fs, statErr := ledger.f.Stat()
	if err != io.EOF || len(names) != 0 || statErr != nil || os.SameFile(cat, fs) || os.SameFile(v, fs) {
		return none, ErrPending
	}
	seal := vethOVSSeal{vethOVSSchema, switchIdentity(cat), switchIdentity(marker), switchIdentity(v),
		b.Birth.Receipt, digest(b.Birth.Generation), b.Birth.Evidence, digest(d.records), b.Plan.Until}
	ref := vethOVSRef{Digest: digest(seal)}
	if !f.stable() || ctx.Err() != nil {
		return none, ErrPending
	}
	err = ledger.createJSON(vethOVSRecord, seal, func() bool {
		entry, e := os.Lstat(filepath.Join(ledger.dir, vethOVSRecord))
		l, le := ledger.f.Stat()
		if e != nil || le != nil {
			return false
		}
		ref.Entry, ref.Ledger = switchIdentity(entry), switchIdentity(l)
		var got vethOVSSeal
		return ref.usable() && ledger.readPinnedJSON(vethOVSRecord, &got, ref.Entry) == nil &&
			got == seal && ctx.Err() == nil && f.stable() && vault.sameActivationCatalog()
	})
	if err != nil || ctx.Err() != nil || !f.stable() {
		return none, ErrPending
	}
	return vethTransferOffer{
		Ref: ref, Prepared: labPreparation{Receipt: profile.receipt(), Catalog: seal.Catalog, Vault: seal.Vault},
		Generation: b.Birth.Generation, Guard: b.Plan.Watch, Until: seal.Until,
	}, nil
}

type vethOVSClaim struct {
	Schema                      string
	Transfer, Round, Generation [32]byte
	PID                         int32
	Born                        uint64
	Until                       time.Time
}

type vethOVSState struct {
	Seal       vethOVSSeal
	Claim      vethOVSClaim
	ClaimEntry switchFile
	Directory  switchFile
}

func labProcessBorn(pid int32) uint64 {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/stat")
	if err != nil || len(b) > 4096 {
		return 0
	}
	return switchStart(pid, string(b))
}

func readVethOVSTransfer(catalog storage, ref vethOVSRef) (vethOVSState, error) {
	ledger, err := vethOVSLedger(catalog).lockDirectory()
	if err != nil {
		return vethOVSState{}, ErrPending
	}
	defer ledger.close()
	return ledger.readVethOVSTransfer(ref)
}

func (ledger *lockedDir) readVethOVSTransfer(ref vethOVSRef) (vethOVSState, error) {
	var none vethOVSState
	if !ref.usable() {
		return none, ErrPending
	}
	st, err := ledger.f.Stat()
	if err != nil || !sameSwitchObject(ref.Ledger, switchIdentity(st)) || !ledger.pinned() {
		return none, ErrPending
	}
	got := vethOVSState{Directory: switchIdentity(st)}
	if _, err := ledger.f.Seek(0, 0); err != nil {
		return none, ErrPending
	}
	names, err := ledger.f.Readdirnames(3)
	if (err != nil && err != io.EOF) || len(names) < 1 || len(names) > 2 {
		return none, ErrPending
	}
	birth, claimed := false, false
	for _, n := range names {
		switch n {
		case vethOVSRecord:
			birth = true
		case vethOVSClaimFile:
			claimed = true
		default:
			return none, ErrPending
		}
	}
	if !birth || (!claimed && got.Directory != ref.Ledger) ||
		ledger.readPinnedJSON(vethOVSRecord, &got.Seal, ref.Entry) != nil || digest(got.Seal) != ref.Digest ||
		got.Seal.Schema != vethOVSSchema || got.Seal.Evidence == [32]byte{} || got.Seal.Receipt.Hold == [32]byte{} ||
		got.Seal.Receipt.Ack == [32]byte{} || got.Seal.Until != got.Seal.Until.UTC() || time.Until(got.Seal.Until) <= 0 {
		return none, ErrPending
	}
	if claimed {
		entry, err := os.Lstat(filepath.Join(ledger.dir, vethOVSClaimFile))
		if err != nil {
			return none, ErrPending
		}
		got.ClaimEntry = switchIdentity(entry)
		if ledger.readPinnedJSON(vethOVSClaimFile, &got.Claim, got.ClaimEntry) != nil ||
			got.Claim.Schema != vethOVSClaimSchema || got.Claim.Transfer != ref.Digest || got.Claim.Round == [32]byte{} ||
			got.Claim.Generation != got.Seal.Generation || got.Claim.PID <= 1 || got.Claim.Born == 0 ||
			got.Claim.Until != got.Claim.Until.UTC() || got.Claim.Until.After(got.Seal.Until) || time.Until(got.Claim.Until) <= 0 {
			return none, ErrPending
		}
	}
	after, err := ledger.f.Stat()
	if err != nil || switchIdentity(after) != got.Directory || !ledger.pinned() {
		return none, ErrPending
	}
	return got, nil
}

// Consume before starting the controller, even if review later declines.
// An interrupted, torn or uncertain claim is sticky. Only a matched child
// and the original supervisor can use the consumed offer.
func claimVethOVSTransfer(ctx context.Context, catalog storage, a labAssignment, round [32]byte) (vethOVSState, error) {
	var none vethOVSState
	pid := int32(os.Getpid())
	born := labProcessBorn(pid)
	if ctx.Err() != nil || born == 0 || round == [32]byte{} || time.Until(a.Until) <= 0 {
		return none, ErrPending
	}
	ledger, err := vethOVSLedger(catalog).lockDirectory()
	if err != nil {
		return none, ErrPending
	}
	defer ledger.close()
	before, err := ledger.readVethOVSTransfer(a.Transfer)
	if err != nil || before.Claim != (vethOVSClaim{}) || before.Seal.Generation != digest(a.Generation) ||
		before.Seal.Catalog != a.Prepared.Catalog || before.Seal.Vault != a.Prepared.Vault ||
		a.Until.After(before.Seal.Until) || ctx.Err() != nil {
		return none, ErrPending
	}
	intent := vethOVSClaim{vethOVSClaimSchema, a.Transfer.Digest, round, before.Seal.Generation, pid, born, a.Until}
	var pinned vethOVSState
	err = ledger.createJSON(vethOVSClaimFile, intent, func() bool {
		var err error
		pinned, err = ledger.readVethOVSTransfer(a.Transfer)
		return err == nil && pinned.Claim == intent && pinned.Seal == before.Seal && ctx.Err() == nil
	})
	if err != nil || ctx.Err() != nil {
		return none, ErrPending
	}
	return pinned, nil
}

// A capability constructed by the controller and supervisor independently
// after a fresh two-signer custody check. It is never reconstructed by a
// normal read, ordinary start, command argument or an on-disk digest.
type vethOVSScope struct {
	assignment labAssignment
	state      vethOVSState
	ctx        context.Context
	authorize  func(context.Context) bool
}

func (v *vethOVSScope) admit() bool {
	return v.ctx.Err() == nil && v.authorize(v.ctx)
}

func (v *vethOVSScope) onRecovery(ctx context.Context) *vethOVSScope {
	copy := *v
	copy.ctx = ctx
	return &copy
}

func (v *vethOVSScope) matchesCatalog(d *lockedDir, activation bool) bool {
	a := v.assignment
	h := v.state.Seal
	if v.ctx.Err() != nil || time.Until(a.Until) <= 0 || time.Until(h.Until) <= 0 ||
		h.Generation != digest(a.Generation) || h.Catalog != a.Prepared.Catalog ||
		h.Vault != a.Prepared.Vault || a.Until.After(h.Until) || !d.pinned() {
		return false
	}
	ledger, err := readVethOVSTransfer(d.storage, a.Transfer)
	cat, serr := d.f.Stat()
	var marker vethCreateEnvelope
	if err != nil || ledger != v.state || serr != nil || !sameSwitchObject(h.Catalog, switchIdentity(cat)) ||
		d.readPinnedJSON(vethCreatePendingName, &marker, h.Marker) != nil ||
		marker.Digest != h.Receipt.Hold || marker.Digest != digest(marker.Record) ||
		marker.Record.Schema != vethCreateSchema {
		return false
	}
	p := marker.Record.Review.Plan
	if !p.valid() || p.Owner != a.Generation.Owner || p.Watch != a.Containment || p.Until != h.Until ||
		!(vethBirth{h.Receipt, a.Generation, p.PeerIDs, h.Evidence}).valid(p, h.Receipt) {
		return false
	}
	if !activation {
		return h.Catalog == switchIdentity(cat) && v.ctx.Err() == nil
	}
	// An activation advances the directory timestamps. At that point the
	// scanner compares the full approved records, exact original generation
	// marker and the exact activation for this round, not merely the path.
	sealed, err := sealActivation(a.Generation.Owner.Target.Intent)
	var actual activationEnvelope
	return err == nil && d.readJSON(activationPendingName, &actual) == nil && actual == sealed && v.ctx.Err() == nil
}
