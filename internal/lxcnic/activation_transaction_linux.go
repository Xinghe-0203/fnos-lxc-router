package lxcnic

import (
	"encoding/hex"
	"encoding/json"
	"maps"
	"math"
	"net"
	"slices"
)

// The private exercise transport reconstructs these transactions by role.
// A future controller must own the lease, veth and an independent recovery
// channel; neither the preflight digest nor this value grants authorization.
type portIntent struct {
	Saved     record
	Approved  Receipt
	Pin       AccessPin
	Before    switchState // verified by verifySwitch under the same exclusive lease
	Attempt   [16]byte    // fresh per attempt; not a client-specified port name
	HostIndex int
	HostMAC   string
}

// The two row IDs come from the insert results, not a subsequent name lookup.
// Binding also covers the attempt, veth, stopped identity, profile and topology.
type ownedRows struct {
	Binding    [32]byte
	Port, Intf string
}

// Fresh row versions for the eight rows that must still match atomically.
// These are expectations, not a claim that the data plane was ever up.
type removalPin struct {
	Rows                     ownedRows
	Current                  switchState
	PortVersion, IntfVersion string
}

func (i portIntent) name() string { return "fr" + hex.EncodeToString(i.Attempt[:6]) }

func uniqueOVSIDs(ids ...string) bool {
	seen := make(map[string]bool)
	for _, id := range ids {
		if !validOVSID(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func (i portIntent) valid() bool {
	p, prof := i.Pin, i.Saved.Profile
	if i.Saved.Phase != Staged || !prof.valid() || i.Saved.receipt() != i.Approved || !p.valid() ||
		p.anchor() != prof.Anchor || p.Uplink.AccessVLAN != prof.Request.AccessVLAN ||
		i.Before.Sequence < 1 || i.Before.Sequence > math.MaxInt64-2 || !uniqueOVSIDs(i.Before.Versions[:]...) ||
		i.Attempt == [16]byte{} || i.Attempt == prof.Nonce || i.HostIndex <= 1 || i.HostIndex > math.MaxInt32 {
		return false
	}
	hw, err := net.ParseMAC(i.HostMAC)
	if err != nil || len(hw) != 6 || hw.String() != i.HostMAC || hw[0]&3 != 2 || i.HostMAC == prof.Request.MAC {
		return false
	}
	for _, member := range []AccessMember{p.Local, p.Uplink} {
		if member.Name == i.name() || member.IfIndex == i.HostIndex || member.MAC == i.HostMAC || member.MAC == prof.Request.MAC {
			return false
		}
	}
	return true
}

func (i portIntent) bind(port, intf string) ownedRows {
	binding := digest(struct {
		Intent     portIntent
		Port, Intf string
	}{i, port, intf})
	return ownedRows{binding, port, intf}
}

func (i portIntent) owns(r ownedRows) bool {
	ids := i.Pin.ids()
	return uniqueOVSIDs(append(ids[:], r.Port, r.Intf)...) && r == i.bind(r.Port, r.Intf)
}

type ovsOp = map[string]any

// Match the complete projection, or no rows at all for a collision guard.
// timeout 0 aborts the entire transaction on the first mismatch (RFC 7047 §5.2.6).
func waitRows(table string, where []any, expect ...ovsOp) ovsOp {
	columns := []string{"_uuid"}
	if len(expect) != 0 {
		columns = slices.Sorted(maps.Keys(expect[0]))
	} else {
		expect = []ovsOp{} // JSON [] rather than null
	}
	return ovsOp{"op": "wait", "table": table, "where": where, "timeout": 0,
		"until": "==", "columns": columns, "rows": expect}
}

func match(col string, v any) []any    { return []any{[]any{col, "==", v}} }
func includes(col string, v any) []any { return []any{[]any{col, "includes", v}} }

func (i portIntent) guards(s switchState, ports any) []ovsOp {
	var ops []ovsOp
	for j, row := range fixedRows(i.Pin) {
		where := match("_uuid", row["_uuid"])
		row["_version"] = uuidAtom(s.Versions[j])
		if j == 0 {
			where = append(where, []any{"bridges", "includes", uuidAtom(i.Pin.BridgeUUID)})
			row["cur_cfg"], row["next_cfg"] = s.Sequence, s.Sequence
		} else if j == 1 {
			row["ports"] = ports
		}
		ops = append(ops, waitRows(accessTable(j), where, row))
	}
	return ops
}

func (i portIntent) tags() []any {
	instance, claim := digest(i.Approved.ID), digest(i)
	return []any{[]any{"fnos-router-id", hex.EncodeToString(instance[:])},
		[]any{"fnos-router-claim", hex.EncodeToString(claim[:])}}
}

func (i portIntent) labels() []any { return []any{"map", i.tags()} }

func (i portIntent) portRow(intf any) ovsOp {
	return ovsOp{"name": i.name(), "interfaces": intf, "vlan_mode": "access", "tag": i.Pin.Uplink.AccessVLAN,
		"trunks": emptySet(), "cvlans": emptySet(), "fake_bridge": false, "protected": false,
		"bond_mode": emptySet(), "lacp": emptySet(), "external_ids": i.labels()}
}

func (i portIntent) threePorts(port any) []any {
	return []any{"set", []any{uuidAtom(i.Pin.Local.PortUUID), uuidAtom(i.Pin.Uplink.PortUUID), port}}
}

func (i portIntent) attach() (portTransaction, error) {
	if !i.valid() {
		return portTransaction{}, ErrActivationTopology
	}
	ops := i.guards(i.Before, pairSet(i.Pin.Local.PortUUID, i.Pin.Uplink.PortUUID))
	for _, table := range []string{"Bridge", "Port", "Interface"} {
		ops = append(ops, waitRows(table, match("name", i.name())))
	}
	for _, table := range []string{"Port", "Interface"} {
		for _, label := range i.tags() {
			ops = append(ops, waitRows(table, includes("external_ids", []any{"map", []any{label}})))
		}
	}
	ops = append(ops, waitRows("Interface", match("ifindex", i.HostIndex)),
		waitRows("Interface", match("mac_in_use", i.HostMAC)),
		waitRows("Interface", match("mac_in_use", i.Saved.Profile.Request.MAC)))
	iface, port := []any{"named-uuid", "router_iface"}, []any{"named-uuid", "router_port"}
	ops = append(ops,
		ovsOp{"op": "insert", "table": "Interface", "uuid-name": iface[1],
			"row": ovsOp{"name": i.name(), "type": "system", "external_ids": i.labels()}},
		ovsOp{"op": "insert", "table": "Port", "uuid-name": port[1], "row": i.portRow(iface)},
		i.changePorts("insert", port))
	return i.finish(ops, i.Before.Sequence, i.threePorts(port), false)
}

func (i portIntent) changePorts(action string, port any) ovsOp {
	return ovsOp{"op": "mutate", "table": "Bridge", "where": match("_uuid", uuidAtom(i.Pin.BridgeUUID)),
		"mutations": []any{[]any{"ports", action, port}}}
}

func (i portIntent) rollback(r removalPin) (portTransaction, error) {
	if !i.valid() || !i.owns(r.Rows) || r.Current.Sequence != i.Before.Sequence+1 ||
		!uniqueOVSIDs(append(r.Current.Versions[:], r.PortVersion, r.IntfVersion)...) ||
		r.Current.Versions[0] == i.Before.Versions[0] || r.Current.Versions[1] == i.Before.Versions[1] {
		return portTransaction{}, ErrActivationTopology
	}
	port, iface := uuidAtom(r.Rows.Port), uuidAtom(r.Rows.Intf)
	ops := i.guards(r.Current, i.threePorts(port))
	pr := i.portRow(iface)
	pr["_uuid"], pr["_version"] = port, uuidAtom(r.PortVersion)
	ir := ovsOp{"_uuid": iface, "_version": uuidAtom(r.IntfVersion), "name": i.name(), "type": "system",
		"external_ids": i.labels(), "ifindex": i.HostIndex, "mac_in_use": i.HostMAC, "mtu": i.Pin.MTU}
	ops = append(ops, waitRows("Port", match("_uuid", port), pr),
		waitRows("Interface", match("_uuid", iface), ir),
		waitRows("Bridge", includes("ports", port), ovsOp{"_uuid": uuidAtom(i.Pin.BridgeUUID)}),
		waitRows("Port", includes("interfaces", iface), ovsOp{"_uuid": port}))
	for _, label := range i.tags() {
		filter := includes("external_ids", []any{"map", []any{label}})
		ops = append(ops, waitRows("Port", filter, ovsOp{"_uuid": port}),
			waitRows("Interface", filter, ovsOp{"_uuid": iface}))
	}
	// Weak references would be silently pruned at commit. Never change a
	// foreign mirror as a side effect of rolling back this attachment.
	for _, col := range []string{"select_src_port", "select_dst_port", "output_port"} {
		ops = append(ops, waitRows("Mirror", includes(col, port)))
	}
	ops = append(ops, i.changePorts("delete", port),
		ovsOp{"op": "delete", "table": "Port", "where": match("_uuid", port)},
		ovsOp{"op": "delete", "table": "Interface", "where": match("_uuid", iface)})
	return i.finish(ops, r.Current.Sequence, pairSet(i.Pin.Local.PortUUID, i.Pin.Uplink.PortUUID), true)
}

// Bind the reply ID to the full command, including the one-use claim. No
// caller-specified rows, expressions, operations or transport are exposed.
type portTransaction struct {
	request []byte
	id      string
	intent  portIntent
	verbs   []string
	removal bool
}

func (i portIntent) finish(ops []ovsOp, seq int64, ports any, removal bool) (portTransaction, error) {
	db := match("_uuid", uuidAtom(i.Pin.DatabaseUUID))
	ops = append(ops,
		ovsOp{"op": "mutate", "table": "Open_vSwitch", "where": db, "mutations": []any{[]any{"next_cfg", "+=", 1}}},
		waitRows("Bridge", match("_uuid", uuidAtom(i.Pin.BridgeUUID)), ovsOp{"ports": ports}),
		waitRows("Open_vSwitch", db, ovsOp{"next_cfg": seq + 1}),
		ovsOp{"op": "commit", "durable": true})
	return encodePortOperations(i, ops, removal)
}

// Share strict envelope handling with the separately enrolled, isolated
// two-patch exercise. No wire operation is user-supplied.
func encodePortOperations(i portIntent, ops []ovsOp, removal bool) (portTransaction, error) {
	binding := digest(ops)
	tx := portTransaction{intent: i, id: hex.EncodeToString(binding[:16]), removal: removal}
	params := []any{"Open_vSwitch"}
	for _, op := range ops {
		params = append(params, op)
		tx.verbs = append(tx.verbs, op["op"].(string))
	}
	raw, err := json.Marshal(ovsOp{"method": "transact", "params": params, "id": tx.id})
	if err != nil || !validID(tx.id) {
		return portTransaction{}, ErrActivationTopology
	}
	tx.request = raw
	return tx, nil
}

// Malformed, timed-out, incomplete or contradictory replies never yield row
// identities. A successful reply proves only a DB transaction, not a working
// port, a connected guest, nor a completed kernel-side rollback.
func (tx portTransaction) result(raw []byte) (ownedRows, error) {
	var none ownedRows
	inserted, err := tx.mutationIDs(raw)
	if err != nil {
		return none, err
	}
	if tx.removal && len(inserted) == 0 {
		return none, nil
	}
	if len(inserted) != 2 || tx.removal {
		return none, ErrPending
	}
	r := tx.intent.bind(inserted[1], inserted[0])
	if !tx.intent.owns(r) {
		return none, ErrPending
	}
	return r, nil
}

// Caller must bind the returned UUIDs to the exact request and reject
// unexpected cardinality or duplicate identities before using them.
func (tx portTransaction) mutationIDs(raw []byte) ([]string, error) {
	m, err := strictActivationObject(raw)
	results, ok := m["result"].([]any)
	remote, present := m["error"]
	if err != nil || !validID(tx.id) || m["id"] != tx.id || len(m) != 3 || !present || remote != nil ||
		!ok || len(tx.verbs) == 0 || len(results) != len(tx.verbs) {
		return nil, ErrPending
	}
	var inserted []string
	for j, verb := range tx.verbs {
		value, ok := results[j].(map[string]any)
		if !ok {
			return nil, ErrPending
		}
		switch verb {
		case "wait", "commit":
			if len(value) != 0 {
				return nil, ErrPending
			}
		case "insert":
			atom, ok := value["uuid"].([]any)
			if len(value) != 1 || !ok || len(atom) != 2 || atom[0] != "uuid" {
				return nil, ErrPending
			}
			id, _ := atom[1].(string)
			inserted = append(inserted, id)
		case "mutate", "delete":
			if len(value) != 1 || value["count"] != json.Number("1") {
				return nil, ErrPending
			}
		default:
			return nil, ErrPending
		}
	}
	return inserted, nil
}
