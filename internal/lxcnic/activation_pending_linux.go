package lxcnic

import (
	"context"
	"crypto/sha256"
	"maps"
)

const (
	activationPendingName = ".activation-pending"
	activationSchema      = "fnos-lxc-ovs-attach-pending/v1"
)

// An intent is neither an OVSDB reply nor evidence that a port exists.
// Keep it separate from .pending: profile publication must never consume it.
type activationIntent struct {
	Schema        string
	Intent        portIntent
	RequestSHA256 [32]byte
}

type activationEnvelope struct {
	Pending activationIntent
	Digest  [32]byte
}

func sealActivation(i portIntent) (activationEnvelope, error) {
	tx, err := i.attach()
	if err != nil {
		return activationEnvelope{}, err
	}
	p := activationIntent{activationSchema, i, sha256.Sum256(tx.request)}
	return activationEnvelope{p, digest(p)}, nil
}

// A second writer may have left a separate unfinished publication. Directory
// timestamps taken after our own creation cannot rule that out. Reuse the
// same bounded scan, comparing all profile contents and the exact hold.
func (d *lockedDir) sameActivationCatalog() bool {
	if _, err := d.f.Seek(0, 0); err != nil {
		return false
	}
	fresh := lockedDir{storage: d.storage, f: d.f, records: map[string]record{}}
	return fresh.scanCatalog() == nil && fresh.hold == d.hold && fresh.inserted == d.inserted && maps.Equal(fresh.records, d.records)
}

// Validate the exact canonical record, the regenerated transaction (including
// its guards and attempt), and the independent staged record. An older codec,
// partial write or ambiguous store must not yield a usable fingerprint.
func (d *lockedDir) readActivation() (activationEnvelope, error) {
	var h activationEnvelope
	before, err := d.f.Stat()
	if err != nil || d.hold != activationPendingName || d.readJSON(activationPendingName, &h) != nil {
		return activationEnvelope{}, ErrPending
	}
	i := h.Pending.Intent
	want, err := sealActivation(i)
	if err != nil || h != want || d.records[i.Approved.ID] != i.Saved ||
		!d.sameActivationCatalog() || (d.inserted && !d.verifyInsertion(h)) || !sameProfile(d, before, i.Saved) {
		return activationEnvelope{}, ErrPending
	}
	return h, nil
}

// Offline storage primitive only. The caller must already hold the private
// store lock. Success means only that this hold was synced and read back.
// There is no live call site, retry, removal or publication path. A future
// native controller still needs its own exclusive lease and independent
// recovery mechanism before any external change may be considered.
func (d *lockedDir) holdActivation(ctx context.Context, i portIntent) error {
	if d == nil || ctx == nil {
		return ErrInvalid
	}
	if d.hold != "" {
		return ErrPending
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	h, err := sealActivation(i)
	if err != nil {
		return err
	}
	before, err := d.f.Stat()
	if err != nil || d.records[i.Approved.ID] != i.Saved || !sameProfile(d, before, i.Saved) {
		return ErrChanged
	}
	if !d.sameActivationCatalog() {
		// The directory no longer matches the initial locked snapshot.
		// Do not add a second marker or allow this handle to be reused.
		d.hold = activationPendingName
		return ErrPending
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	// From the first write attempt all uncertainty is sticky, even for this
	// same handle. Never unlink a short, corrupt or conflicting marker.
	d.hold = activationPendingName
	err = d.createJSON(activationPendingName, h, func() bool {
		if ctx.Err() != nil {
			return false
		}
		got, err := d.readActivation()
		return err == nil && got == h
	})
	if err != nil || ctx.Err() != nil {
		return ErrPending
	}
	return nil
}
