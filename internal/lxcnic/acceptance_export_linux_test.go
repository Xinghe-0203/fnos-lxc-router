package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Capture the existing isolated rehearsal's exact bytes, not a replacement
// set of canned UUIDs. The callbacks use no daemon, live ports or sockets.
func capturedCycle(t *testing.T) OVSArchive {
	t.Helper()
	f := newCycleLab(t)
	var a OVSArchive
	read, pin, remove := f.c.read, f.c.recovery.pin, f.c.recovery.remove
	// The process boundary in this fixture is simulated. Preserve the
	// separate pin callback's own observation before the controller writes.
	f.c.recovery.pin = func(ctx context.Context, b guardedRows, raw string) (guardedRows, error) {
		arm := supervisorArm{"fnos-lxc-ovs-supervision/v1", 123, digest(b.Watch)}
		a.SupervisorArm, _ = json.Marshal(arm)
		record := insertRecord{insertSchema, b.Watch.Plan.Hold.Digest, arm.Watch, b.Rows, []byte(raw)}
		copy, _ := json.Marshal(insertEnvelope{record, digest(record)})
		a.SupervisorReceiptSHA256 = fmt.Sprintf("%x", sha256.Sum256(copy))
		return pin(ctx, b, raw)
	}
	f.c.read = func(ctx context.Context, s cycleSelection) ([]byte, error) {
		raw, err := read(ctx, s)
		check(t, err)
		req, err := s.encode()
		check(t, err)
		a.Reads[s.cut] = OVSRead{s.id, fmt.Sprintf("%x", sha256.Sum256(req)), raw}
		return raw, nil
	}
	f.c.recovery.remove = func(ctx context.Context, b guardedRows, p withdrawalProposal) ([]byte, error) {
		raw, err := remove(ctx, b, p)
		check(t, err)
		a.UndoReply, a.UndoSHA256 = raw, fmt.Sprintf("%x", p.Request)
		return raw, nil
	}
	proof, err := f.c.run(t.Context(), f.s, f.target)
	if proof == [32]byte{} || err != ErrPending {
		t.Fatal("no isolated rehearsal")
	}
	a.Pending, err = os.ReadFile(filepath.Join(f.s.dir, activationPendingName))
	check(t, err)
	a.Inserted, err = os.ReadFile(filepath.Join(f.s.dir, activationInsertName))
	check(t, err)
	return a
}

func TestInspectOVSArchive(t *testing.T) {
	a := capturedCycle(t)
	id, err := InspectOVSArchive(a)
	check(t, err)
	if id.PortUUID != rowID(202) || id.InterfaceUUID != rowID(201) || id.Request != request() || id.HostIndex != 28 ||
		id.Revision != 4 || id.ProfileDigest == [32]byte{} || id.Identity == [32]byte{} {
		t.Fatal("lost binding")
	}
	b, err := json.Marshal(id)
	check(t, err)
	if string(b) != "{}" {
		t.Fatal("exposed private identity")
	}
	other := capturedCycle(t)
	for name, alter := range map[string]func(*OVSArchive){
		"other supervisor":         func(a *OVSArchive) { a.SupervisorArm = other.SupervisorArm },
		"other supervisor receipt": func(a *OVSArchive) { a.SupervisorReceiptSHA256 = other.SupervisorReceiptSHA256 },
		"noncanonical":             func(a *OVSArchive) { a.Pending = append(bytes.Clone(a.Pending), '\n') },
		"oversize":                 func(a *OVSArchive) { a.Inserted = make([]byte, recordLimit(activationInsertName)+1) },
		"other attempt":            func(a *OVSArchive) { a.Inserted = other.Inserted },
		"select digest":            func(a *OVSArchive) { a.Reads[0].RequestSHA256 = a.Reads[1].RequestSHA256 },
		"select id":                func(a *OVSArchive) { a.Reads[1].ID = a.Reads[0].ID },
		"no owned cut":             func(a *OVSArchive) { a.Reads[1] = a.Reads[0] },
		"wrong ofport": func(a *OVSArchive) {
			a.Reads[0].Reply = bytes.Replace(a.Reads[0].Reply, []byte(`"ofport":65534`), []byte(`"ofport":3`), 1)
		},
		"wrong tag": func(a *OVSArchive) {
			a.Reads[1].Reply = bytes.ReplaceAll(a.Reads[1].Reply, []byte(`"tag":88`), []byte(`"tag":89`))
		},
		"renamed": func(a *OVSArchive) {
			a.Reads[1].Reply = bytes.ReplaceAll(a.Reads[1].Reply, []byte(id.HostName), []byte("frsubstitute"))
		},
		"orphan": func(a *OVSArchive) {
			a.Reads[2].Reply = bytes.Replace(a.Reads[2].Reply, []byte(`"rows":[]`), []byte(`"rows":[{}]`), 1)
		},
		"rollback request": func(a *OVSArchive) { a.UndoSHA256 = a.Reads[2].RequestSHA256 },
		"rollback result": func(a *OVSArchive) {
			a.UndoReply = bytes.Replace(a.UndoReply, []byte(`"count":1`), []byte(`"count":0`), 1)
		},
		"forged row": func(a *OVSArchive) {
			var e insertEnvelope
			check(t, json.Unmarshal(a.Inserted, &e))
			e.Record.Rows.Port = rowID(999)
			e.Digest = digest(e.Record)
			a.Inserted, _ = json.Marshal(e)
			a.SupervisorReceiptSHA256 = fmt.Sprintf("%x", sha256.Sum256(a.Inserted))
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := a
			alter(&bad)
			if got, err := InspectOVSArchive(bad); err != ErrPending || got != (OVSArchiveIdentity{}) {
				t.Fatal("accepted or leaked mismatched archive")
			}
		})
	}
}
