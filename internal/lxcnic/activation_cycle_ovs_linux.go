package lxcnic

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strconv"
)

// The observer never accepts wire bytes, arbitrary operations or columns.
// Each request is regenerated from the exact intent and insert ownership.
type cycleSelection struct {
	intent portIntent
	cut    cycleCut
	rows   ownedRows
	id     string
	ready  *readyWindow // local, synchronous only; never encoded or sent to OVSDB
}

type cycleReader func(context.Context, cycleSelection) ([]byte, error)

type cycleCut uint8

const (
	cutBefore cycleCut = iota
	cutInserted
	cutRemoved
)

// All selectors are UUID scoped. On removal, the original two-port topology
// alone is insufficient: both inserted UUIDs must be absent in the same cut.
func (i portIntent) cycleProjection(cut cycleCut, rows ownedRows) ([]ovsOp, error) {
	if !i.valid() || cut > cutRemoved || (cut == cutBefore && rows != (ownedRows{})) ||
		(cut != cutBefore && !i.owns(rows)) {
		return nil, ErrActivationTopology
	}
	base := fixedRows(i.Pin)
	seq := json.Number(strconv.FormatInt(i.Before.Sequence+int64(cut), 10))
	base[0]["cur_cfg"], base[0]["next_cfg"] = seq, seq
	if cut == cutBefore {
		return base[:], nil
	}
	port := ovsOp{"_uuid": uuidAtom(rows.Port)}
	intf := ovsOp{"_uuid": uuidAtom(rows.Intf)}
	if cut == cutInserted {
		base[1]["ports"] = i.threePorts(port["_uuid"])
		maps.Copy(port, i.portRow(intf["_uuid"]))
		port["tag"] = integer(int(i.Pin.Uplink.AccessVLAN))
		intf["name"], intf["type"], intf["external_ids"] = i.name(), "system", i.labels()
		intf["ifindex"], intf["mac_in_use"], intf["mtu"] = integer(i.HostIndex), i.HostMAC, integer(i.Pin.MTU)
		intf["error"] = emptySet()
	}
	return append(base[:], port, intf), nil
}

// Compare the tiny OVS sets/maps as multisets; neither an extra member nor
// two copies of one member can stand in for the expected pair or triple.
func sameCycleSet(got, want any) bool {
	a, ok := got.([]any)
	b := want.([]any)
	if !ok || len(a) != 2 || a[0] != b[0] {
		return false
	}
	actual, ok := a[1].([]any)
	expected := b[1].([]any)
	if !ok || len(actual) != len(expected) {
		return false
	}
	remaining := slices.Clone(expected)
	for _, v := range actual {
		n := slices.IndexFunc(remaining, func(x any) bool { return reflect.DeepEqual(x, v) })
		if n < 0 {
			return false
		}
		remaining = slices.Delete(remaining, n, n+1)
	}
	return true
}

func cycleRow(result any, want ovsOp, absent bool) (string, bool) {
	op, ok := result.(ovsOp)
	rows, array := op["rows"].([]any)
	if !ok || len(op) != 1 || !array {
		return "", false
	}
	if absent {
		return "", len(rows) == 0
	}
	if len(rows) != 1 {
		return "", false
	}
	row, ok := rows[0].(ovsOp)
	atom, has := row["_version"].([]any)
	if !ok || !has || len(atom) != 2 || atom[0] != "uuid" {
		return "", false
	}
	version, _ := atom[1].(string)
	delete(row, "_version")
	for _, k := range []string{"ports", "external_ids"} {
		if v, exists := want[k]; exists && sameCycleSet(row[k], v) {
			row[k] = v
		}
	}
	return version, validOVSID(version) && reflect.DeepEqual(row, want)
}

func (s cycleSelection) encode() ([]byte, error) {
	i := s.intent
	want, err := i.cycleProjection(s.cut, s.rows)
	if err != nil || !validID(s.id) {
		return nil, ErrActivationTopology
	}
	params := []any{"Open_vSwitch"}
	for j, row := range want {
		where := match("_uuid", row["_uuid"])
		if j == 0 {
			where = append(where, []any{"bridges", "includes", uuidAtom(i.Pin.BridgeUUID)})
		}
		cols := append(slices.Collect(maps.Keys(row)), "_version")
		slices.Sort(cols)
		// Rows 6 and 7 are Port and Interface, just like 4 and 5.
		index := j
		if index >= 6 {
			index -= 2
		}
		params = append(params, readSelection{"select", accessTable(index), where, cols})
	}
	return json.Marshal(ovsOp{"id": s.id, "method": "transact", "params": params})
}

func (read cycleReader) observe(ctx context.Context, i portIntent, cut cycleCut, rows ownedRows) (removalPin, error) {
	return read.observeWindow(ctx, i, cut, rows, nil)
}

func (read cycleReader) observeWindow(ctx context.Context, i portIntent, cut cycleCut, rows ownedRows, window *readyWindow) (removalPin, error) {
	var none removalPin
	want, err := i.cycleProjection(cut, rows)
	if err != nil || read == nil || ctx == nil || ctx.Err() != nil {
		return none, ErrActivationTopology
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil || nonce == [16]byte{} {
		return none, ErrActivationTopology
	}
	id := hex.EncodeToString(nonce[:])
	q := cycleSelection{i, cut, rows, id, window}
	raw, err := read(ctx, q)
	if err != nil || ctx.Err() != nil {
		return none, ErrActivationTopology
	}
	return parseCycleReply(i, cut, rows, q.finalID(), raw, want)
}

// Both the live reader and the offline archive checker derive want from the
// same pinned intent. Only the live reader chooses the fresh challenge.
func parseCycleReply(i portIntent, cut cycleCut, rows ownedRows, id string, raw []byte, want []ovsOp) (removalPin, error) {
	var none removalPin
	obj, err := strictActivationObject(raw)
	results, ok := obj["result"].([]any)
	remote, has := obj["error"]
	if err != nil || len(obj) != 3 || obj["id"] != id || !has || remote != nil || !ok || len(results) != len(want) {
		return none, ErrActivationTopology
	}
	var versions [8]string
	for j, row := range want {
		versions[j], ok = cycleRow(results[j], row, j >= 6 && cut == cutRemoved)
		if !ok {
			return none, ErrActivationTopology
		}
	}
	state := switchState{Sequence: i.Before.Sequence + int64(cut)}
	copy(state.Versions[:], versions[:6])
	if (cut == cutBefore && state != i.Before) || !slices.Equal(state.Versions[2:], i.Before.Versions[2:]) {
		return none, ErrActivationTopology
	}
	// Only DB and Bridge may change. The two inserts must supply their
	// own fresh versions, not a recycled before-image or each other's.
	seen := i.Before.Versions[:]
	if cut != cutBefore {
		seen = append(seen, versions[0], versions[1])
	}
	if cut == cutInserted {
		seen = append(seen, versions[6], versions[7])
	}
	if !uniqueOVSIDs(seen...) {
		return none, ErrActivationTopology
	}
	return removalPin{rows, state, versions[6], versions[7]}, nil
}
