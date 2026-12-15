package lxcnic

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

// OVSArchive contains private copies, not commands. Reads are the exact
// before, inserted and removed projections, in that order. []byte fields
// preserve the original bytes, including any whitespace in a reply.
type OVSArchive struct {
	// Original .armed and SHA-256 of the supervisor's own insert receipt,
	// kept independently of the controller's journal.
	SupervisorArm           []byte     `json:"supervisorArm"`
	SupervisorReceiptSHA256 string     `json:"supervisorReceiptSha256"`
	Pending                 []byte     `json:"pending"`
	Inserted                []byte     `json:"inserted"`
	Reads                   [3]OVSRead `json:"reads"`
	UndoSHA256              string     `json:"undoRequestSha256"`
	UndoReply               []byte     `json:"undoReply"`
}

type OVSRead struct {
	ID            string `json:"id"`
	RequestSHA256 string `json:"requestSha256"`
	Reply         []byte `json:"reply"`
}

// OVSArchiveIdentity is for private, in-memory comparisons with separate
// network observations only. Do not print or expose these values on the panel.
type OVSArchiveIdentity struct {
	Request                                    Request  `json:"-"`
	Revision                                   uint64   `json:"-"`
	Identity, ProfileDigest                    [32]byte `json:"-"`
	PortUUID, InterfaceUUID, HostName, HostMAC string   `json:"-"`
	HostIndex, UplinkOFPort                    int      `json:"-"`
}

func canonicalCopy(raw []byte, name string, dst any) bool {
	if len(raw) == 0 || int64(len(raw)) > recordLimit(name) || json.Unmarshal(raw, dst) != nil {
		return false
	}
	b, err := json.Marshal(dst)
	return err == nil && bytes.Equal(b, raw)
}

// InspectOVSArchive performs no I/O and releases no hold. Reconstruct the
// bounded requests rather than trusting a name, an IDs-only summary or a
// caller's claim that a transaction committed. This cannot authenticate the
// observer, storage, reply origin, actual link or current forwarding state.
func InspectOVSArchive(a OVSArchive) (OVSArchiveIdentity, error) {
	var none OVSArchiveIdentity
	var h activationEnvelope
	var e insertEnvelope
	var arm supervisorArm
	if !canonicalCopy(a.Pending, activationPendingName, &h) || !canonicalCopy(a.Inserted, activationInsertName, &e) ||
		!canonicalCopy(a.SupervisorArm, ".armed", &arm) || arm.Schema != "fnos-lxc-ovs-supervision/v1" ||
		arm.PID <= 1 || arm.PID > 2147483647 || arm.Watch != e.Record.Watch ||
		a.SupervisorReceiptSHA256 != fmt.Sprintf("%x", sha256.Sum256(a.Inserted)) {
		return none, ErrPending
	}
	i, rec := h.Pending.Intent, e.Record
	sealed, err := sealActivation(i)
	if err != nil || sealed != h || rec.Schema != insertSchema || rec.Hold != h.Digest ||
		rec.Watch == [32]byte{} || e.Digest != digest(rec) {
		return none, ErrPending
	}
	tx, err := i.attach()
	if err != nil {
		return none, ErrPending
	}
	owned, err := tx.result(rec.Reply)
	if err != nil || owned != rec.Rows {
		return none, ErrPending
	}
	seen := map[string]bool{tx.id: true}
	var cuts [3]removalPin
	for n, read := range a.Reads {
		rows := owned
		if n == 0 {
			rows = ownedRows{}
		}
		cut := cycleCut(n)
		query, err := (cycleSelection{i, cut, rows, read.ID}).encode()
		if err != nil || seen[read.ID] || read.RequestSHA256 != fmt.Sprintf("%x", sha256.Sum256(query)) {
			return none, ErrPending
		}
		seen[read.ID] = true
		want, err := i.cycleProjection(cut, rows)
		if err != nil {
			return none, ErrPending
		}
		cuts[n], err = parseCycleReply(i, cut, rows, read.ID, read.Reply, want)
		if err != nil {
			return none, ErrPending
		}
	}
	after, restored := cuts[cutInserted], cuts[cutRemoved]
	undo, err := i.rollback(after)
	if err != nil || seen[undo.id] || a.UndoSHA256 != fmt.Sprintf("%x", sha256.Sum256(undo.request)) ||
		!uniqueOVSIDs(after.Current.Versions[0], after.Current.Versions[1], after.PortVersion, after.IntfVersion,
			restored.Current.Versions[0], restored.Current.Versions[1]) {
		return none, ErrPending
	}
	if _, err := undo.result(a.UndoReply); err != nil {
		return none, ErrPending
	}
	return OVSArchiveIdentity{Request: i.Saved.Profile.Request, Revision: i.Approved.Revision,
		Identity: i.Saved.Profile.Identity, ProfileDigest: i.Approved.Digest, PortUUID: owned.Port, InterfaceUUID: owned.Intf,
		HostName: i.name(), HostMAC: i.HostMAC, HostIndex: i.HostIndex, UplinkOFPort: i.Pin.Uplink.OFPort}, nil
}
