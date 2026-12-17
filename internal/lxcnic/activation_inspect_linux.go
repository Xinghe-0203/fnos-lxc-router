package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// OVSHold describes local evidence only. None of these observations settles
// a hold, authenticates an archive, or grants an operation on a switch.
type OVSHold uint8

const (
	OVSIntentOnly OVSHold = iota + 1
	OVSControllerCopy
	OVSSupervisorCopy
	OVSMatchingCopies
	OVSWithdrawalMarker
	OVSOrdinaryReadback
	OVSLossReadback
)

// OVSArchiveRef names just the privately retained supervisor record. The
// digest must be obtained independently; it is not a signature. A zero
// value requests a journal-only inspection, without searching for archives.
type OVSArchiveRef struct{ Launch, SHA256 [32]byte }

// InspectOVSHold compares copies of completed or interrupted journal writes.
// Unlike CheckOVSLab it never attempts to prepare the stores for a new round.
func InspectOVSHold(ctx context.Context, r Receipt, ref OVSArchiveRef) (OVSHold, error) {
	if ctx == nil || ctx.Err() != nil {
		return 0, ErrReview
	}
	scope := rootOperatorScope()
	parent := filepath.Dir(scope.catalog.dir)
	anchor := nativeDirectory(parent, false)
	before, ok := currentManagementProcess()
	if !ok || !anchor.valid() {
		return 0, ErrReview
	}
	status, err := scope.inspectHold(ctx, r, ref)
	after, ok := currentManagementProcess()
	if !ok || before != after || anchor != nativeDirectory(parent, false) || ctx.Err() != nil {
		return 0, ErrReview
	}
	return status, err
}

// Pin every file in the bounded one-round journals through the entire
// comparison; for the shared archive pin only the exact requested entry.
type holdSnapshot struct {
	d     *lockedDir
	dir   switchFile
	files map[string]switchFile
}

func openHoldSnapshot(s storage, limit int, only string) (*holdSnapshot, error) {
	d, err := s.lockDirectory()
	if err != nil {
		return nil, err
	}
	st, err := d.f.Stat()
	if err != nil {
		d.close()
		return nil, ErrPrivate
	}
	snap := &holdSnapshot{d, switchIdentity(st), make(map[string]switchFile)}
	names := []string{only}
	if only == "" {
		names, err = d.f.Readdirnames(limit + 1)
		if err != nil && err != io.EOF || len(names) > limit {
			d.close()
			return nil, ErrPrivate
		}
	}
	for _, name := range names {
		file, err := os.Lstat(filepath.Join(d.dir, name))
		if err != nil || !nativeRegular(file, d.owner, nativeEvidenceLimit) {
			d.close()
			return nil, ErrPrivate
		}
		snap.files[name] = switchIdentity(file)
	}
	return snap, nil
}

func (s *holdSnapshot) stable() bool {
	for name, pin := range s.files {
		file, err := os.Lstat(filepath.Join(s.d.dir, name))
		if err != nil || switchIdentity(file) != pin {
			return false
		}
	}
	st, err := s.d.f.Stat()
	return err == nil && switchIdentity(st) == s.dir && s.d.pinned()
}

func (s *holdSnapshot) take(name string, dst any) []byte {
	if _, ok := s.files[name]; !ok {
		return nil
	}
	raw, pin, err := s.d.nativeRead(name, int(recordLimit(name)))
	if err != nil || pin != s.files[name] || !canonicalCopy(raw, name, dst) {
		return nil
	}
	return raw
}

// Do not reconstitute a transfer capability or treat an expired claim as
// live. The ordinary scanner must continue to reject a creation marker even
// if the static copies of the birth and claim happen to agree.
func (s *holdSnapshot) birthMatches(vault, ledger *holdSnapshot, i portIntent) (vethCreatePlan, bool) {
	var m vethCreateEnvelope
	var seal vethOVSSeal
	var q vethOVSClaim
	var zero [32]byte
	if s.take(vethCreatePendingName, &m) == nil || len(ledger.files) != 2 ||
		ledger.take(vethOVSRecord, &seal) == nil || ledger.take(vethOVSClaimFile, &q) == nil {
		return vethCreatePlan{}, false
	}
	p := m.Record.Review.Plan
	return p, m.Record.Schema == vethCreateSchema && m.Digest == digest(m.Record) &&
		m.Record.Wire != zero && m.Record.Review.Challenge != zero && p.valid() && p.Owner.Target.Intent == i &&
		seal.Schema == vethOVSSchema && seal.Marker == s.files[vethCreatePendingName] &&
		sameSwitchObject(seal.Catalog, s.dir) && sameSwitchObject(seal.Vault, vault.dir) &&
		seal.Receipt.Hold == m.Digest && seal.Receipt.Ack != zero && seal.Evidence != zero &&
		seal.Generation != zero && seal.Until == p.Until && seal.Records == digest(s.d.records) &&
		q.Schema == vethOVSClaimSchema && q.Transfer == digest(seal) && q.Round != zero && q.Generation == seal.Generation &&
		q.PID > 1 && q.Born != 0 && !q.Until.IsZero() && q.Until == q.Until.UTC() && !q.Until.After(seal.Until)
}

func (c *holdSnapshot) intentFor(r Receipt) (activationEnvelope, []byte, error) {
	var h activationEnvelope
	pending := c.take(activationPendingName, &h)
	i := h.Pending.Intent
	if pending == nil || i.Approved != r {
		return activationEnvelope{}, nil, ErrChanged
	}
	expect, err := sealActivation(i)
	if err != nil || expect != h {
		return activationEnvelope{}, nil, ErrPrivate
	}
	var profiles []string
	for name := range c.files {
		switch name {
		case vethCreatePendingName, activationPendingName, activationInsertName:
		default:
			profiles = append(profiles, name)
		}
	}
	if c.d.scanProfiles(profiles) != nil || c.d.records[r.ID] != i.Saved {
		return activationEnvelope{}, nil, ErrPrivate
	}
	return h, pending, nil
}

type journalCopies struct {
	arm, controller, supervisor []byte
	receipt                     insertRecord
	fence                       [32]byte
}

// The marker is written before dispatch. Without the independent archive,
// even a well-formed marker cannot prove the request was sent or committed.
func (e *journalCopies) compare(c, vault *holdSnapshot, h activationEnvelope) OVSHold {
	var zero [32]byte
	var record insertRecord
	for name := range vault.files {
		switch name {
		case ".armed", activationInsertName, ".withdrawal-attempted":
		default:
			return 0
		}
	}
	var arm supervisorArm
	armBytes := vault.take(".armed", &arm)
	if len(vault.files) > 0 && (armBytes == nil || arm.Schema != "fnos-lxc-ovs-supervision/v1" ||
		arm.PID <= 1 || arm.PID > 2147483647 || arm.Watch == zero) {
		return 0
	}
	var copies [2][]byte
	status := OVSIntentOnly
	for n, store := range []*holdSnapshot{c, vault} {
		if _, ok := store.files[activationInsertName]; !ok {
			continue
		}
		var receipt insertEnvelope
		copies[n] = store.take(activationInsertName, &receipt)
		if copies[n] == nil || armBytes == nil || receipt.Record.Watch != arm.Watch ||
			!receipt.matchesIntent(h) {
			return 0
		}
		record = receipt.Record
		if n == 0 {
			status = OVSControllerCopy
		} else {
			status = OVSSupervisorCopy
		}
	}
	if copies[0] != nil && copies[1] != nil {
		if !bytes.Equal(copies[0], copies[1]) {
			return 0
		}
		status = OVSMatchingCopies
	}
	var fence [32]byte
	if _, ok := vault.files[".withdrawal-attempted"]; ok {
		if status != OVSMatchingCopies || vault.take(".withdrawal-attempted", &fence) == nil || fence == zero {
			return 0
		}
		status = OVSWithdrawalMarker
	}
	*e = journalCopies{armBytes, copies[0], copies[1], record, fence}
	return status
}

func (s operatorScope) inspectHold(ctx context.Context, r Receipt, ref OVSArchiveRef) (status OVSHold, result error) {
	var zero [32]byte
	if ctx == nil || ctx.Err() != nil || s.catalog.transfer != nil || !s.local(0) ||
		!validID(r.ID) || r.Phase != Staged || r.Revision < 4 || r.Revision%2 != 0 || r.Digest == zero ||
		(ref.Launch == zero) != (ref.SHA256 == zero) {
		return 0, ErrReview
	}
	var held []*holdSnapshot
	defer func() {
		for _, snap := range held {
			if !snap.stable() {
				status, result = 0, ErrPrivate
			}
		}
		for _, snap := range held {
			if snap.d.f.Close() != nil {
				status, result = 0, ErrPrivate
			}
		}
		if ctx.Err() != nil {
			status, result = 0, ErrReview
		}
	}()
	open := func(store storage, limit int, only string) (*holdSnapshot, error) {
		snap, err := openHoldSnapshot(store, limit, only)
		if err == nil {
			held = append(held, snap)
		}
		return snap, err
	}
	c, err := open(s.catalog, maxEntries+3, "")
	if err != nil {
		return 0, err
	}
	h, pending, err := c.intentFor(r)
	if err != nil {
		return 0, err
	}
	vault, err := open((supervisorInputs{catalog: s.catalog}).privateVault(), 3, "")
	if err != nil {
		return 0, err
	}
	var birth vethCreatePlan
	if _, ok := c.files[vethCreatePendingName]; ok {
		ledger, e := open(vethOVSLedger(s.catalog), 2, "")
		if e != nil {
			return 0, e
		}
		if birth, ok = c.birthMatches(vault, ledger, h.Pending.Intent); !ok {
			return 0, ErrPrivate
		}
	}
	var evidence journalCopies
	status = evidence.compare(c, vault, h)
	if status == 0 {
		return 0, ErrPrivate
	}
	if ref == (OVSArchiveRef{}) {
		return status, ErrPending
	}
	// The installed archive writer belongs only to the birth-bound native
	// worker. An unattested stand-alone copy cannot stand in for its ledger.
	if status != OVSWithdrawalMarker || birth == (vethCreatePlan{}) || ctx.Err() != nil {
		return 0, ErrPrivate
	}
	// Do not pick a record by timestamp, port name, PID or a directory scan.
	archive := storage{dir: filepath.Join(filepath.Dir(s.catalog.dir), filepath.Base(nativeArchive)), owner: s.catalog.owner}
	name := hex.EncodeToString(ref.Launch[:]) + ".json"
	saved, err := open(archive, 1, name)
	if err != nil {
		return 0, err
	}
	raw, pin, err := saved.d.nativeRead(name, nativeEvidenceLimit)
	var record supervisorReadback
	if err != nil || pin != saved.files[name] || sha256.Sum256(raw) != ref.SHA256 ||
		!canonicalWithin(raw, nativeEvidenceLimit, &record) {
		return 0, ErrPrivate
	}
	a := OVSArchive{SupervisorArm: evidence.arm, SupervisorReceiptSHA256: fmt.Sprintf("%x", sha256.Sum256(evidence.supervisor)),
		Pending: pending, Inserted: evidence.controller, Reads: record.Reads, UndoSHA256: record.UndoSHA256, UndoReply: record.UndoReply}
	return record.compareHold(a, h, evidence.receipt, birth, evidence.fence)
}

func (r supervisorReadback) compareHold(a OVSArchive, h activationEnvelope, receipt insertRecord, birth vethCreatePlan, fence [32]byte) (OVSHold, error) {
	i := h.Pending.Intent
	b := r.Bound
	w := b.Watch
	p := w.Plan
	var zero [32]byte
	if r.Schema != captureSchema || p.Hold != h || digest(w) != receipt.Watch || b.Rows != receipt.Rows ||
		b.ReplySHA256 != sha256.Sum256(receipt.Reply) || !(cycleTarget{i, p.Link}).valid() ||
		w.ID == zero || p.Epoch == zero || p.Approval == zero || w.ID == p.Epoch || w.ID == p.Approval || p.Epoch == p.Approval ||
		p.Until.IsZero() || p.Until != p.Until.UTC() ||
		p.Link != birth.Owner.Target.Link || p.Epoch != birth.Owner.Epoch || p.Until.After(birth.Until) {
		return 0, ErrPrivate
	}
	pre := r.Preflight
	query, err := selectOnly(i.Pin, pre.ID)
	if err != nil || pre.RequestSHA256 != fmt.Sprintf("%x", sha256.Sum256(query)) {
		return 0, ErrPrivate
	}
	state, err := verifySwitch(pre.Reply, pre.ID, i.Pin)
	if err != nil || state != i.Before {
		return 0, ErrPrivate
	}
	inspected, err := a.inspect(pre.ID)
	if err != nil {
		return 0, ErrPrivate
	}
	after, restored := inspected.cuts[cutInserted], inspected.cuts[cutRemoved]
	if withdrawalFence(b, inspected.undo) != fence ||
		!r.Evidence.matchesRemoval(b, after, restored) {
		return 0, ErrPrivate
	}
	if r.Evidence.Ordinary != zero {
		return OVSOrdinaryReadback, ErrPending
	}
	return OVSLossReadback, ErrPending
}
