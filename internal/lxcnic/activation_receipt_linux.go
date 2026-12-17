package lxcnic

import (
	"context"
	"crypto/sha256"
	"os"
)

const (
	activationInsertName = ".activation-inserted"
	insertSchema         = "fnos-lxc-ovs-insert-receipt/v1"
)

// A second, immutable local record. The original intent remains untouched.
// Watch binds the independent supervisor's exact plan, not just a port name.
// Reply is base64 in JSON so even insignificant whitespace survives readback.
// This is evidence of an insert result, NOT proof of current row ownership,
// supervisor durability, data-plane state or successful removal.
type insertRecord struct {
	Schema      string
	Hold, Watch [32]byte
	Rows        ownedRows
	Reply       []byte
}
type insertEnvelope struct {
	Record insertRecord
	Digest [32]byte
}

// Regenerate the exact transaction from the original intent and decode the
// archived raw reply again. Never reconstruct receipt UUIDs from a name or
// fresh topology. A reopened catalog remains pending even on success.
func (d *lockedDir) verifyInsertion(h activationEnvelope) bool {
	var e insertEnvelope
	if !d.inserted || d.readJSON(activationInsertName, &e) != nil {
		return false
	}
	return (d.insertDigest == [32]byte{} || e.Digest == d.insertDigest) && e.matchesIntent(h)
}

func (e insertEnvelope) matchesIntent(h activationEnvelope) bool {
	r := e.Record
	if r.Schema != insertSchema || r.Hold != h.Digest || r.Watch == [32]byte{} || e.Digest != digest(r) {
		return false
	}
	tx, err := h.Pending.Intent.attach()
	if err != nil {
		return false
	}
	got, err := tx.result(r.Reply)
	return err == nil && got == r.Rows
}

func (d *lockedDir) holdInsertion(ctx context.Context, b guardedRows, reply []byte) (os.FileInfo, error) {
	if d == nil || ctx == nil || ctx.Err() != nil || d.inserted || len(reply) > maxActivationReply ||
		b.ReplySHA256 != sha256.Sum256(reply) {
		return nil, ErrPending
	}
	h, err := d.readActivation()
	w := b.Watch
	if err != nil || h != w.Plan.Hold || w.ID == [32]byte{} || w.ID == w.Plan.Epoch ||
		w.Plan.Epoch == [32]byte{} || w.Plan.Approval == [32]byte{} ||
		!(cycleTarget{h.Pending.Intent, w.Plan.Link}).valid() {
		return nil, ErrPending
	}
	tx, err := h.Pending.Intent.attach()
	if err != nil {
		return nil, ErrPending
	}
	rows, err := tx.result(reply)
	if err != nil || rows != b.Rows || ctx.Err() != nil {
		return nil, ErrPending
	}
	r := insertRecord{insertSchema, h.Digest, digest(w), rows, reply}
	d.inserted, d.insertDigest = true, digest(r)
	var next os.FileInfo
	err = d.createJSON(activationInsertName, insertEnvelope{r, d.insertDigest}, func() bool {
		if ctx.Err() != nil {
			return false
		}
		var err error
		next, err = d.f.Stat()
		return err == nil && sameCycleHold(d, next, h)
	})
	if err != nil || ctx.Err() != nil {
		return nil, ErrPending
	}
	return next, nil
}
