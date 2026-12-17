package lxcnic

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"net"
	"reflect"
)

// A separate, closed topology for a *real* OVSDB insert and withdrawal.
// No physical port, system interface, tunnel, LXC endpoint or general OVS
// operation can be expressed by this approval. Both bridges must already
// exist, each with just its own down, unnumbered LOCAL interface. No other
// bridge in this OVS instance is allowed; this is NOT a NAS LAN mode.
const patchSchema = "fnos-lxc-isolated-patch/v1"

type patchLocal struct {
	Bridge, Port, Interface string
	Index                   int
	MAC                     string
}

type patchEnrollment struct {
	Schema, Boot, Database string
	Sequence               int64
	Local                  [2]patchLocal
}

func (e patchEnrollment) ids() []string {
	a, b := e.Local[0], e.Local[1]
	return []string{e.Database, a.Bridge, a.Port, a.Interface, b.Bridge, b.Port, b.Interface}
}

func (e patchEnrollment) valid() bool {
	if e.Schema != patchSchema || !uniqueOVSIDs(append(e.ids(), e.Boot)...) ||
		e.Sequence < 1 || e.Sequence > math.MaxInt64-2 ||
		e.Local[0].Index == e.Local[1].Index || e.Local[0].MAC == e.Local[1].MAC {
		return false
	}
	for _, b := range e.Local {
		m, err := net.ParseMAC(b.MAC)
		if err != nil || len(m) != 6 || m[0]&3 != 2 || m.String() != b.MAC || b.Index <= 1 || b.Index > math.MaxInt32 {
			return false
		}
	}
	return true
}

func patchBridge(i int) string { return [...]string{"fnr-lab-a", "fnr-lab-b"}[i] }

type patchIDs [4]string // A interface, A port, B interface, B port in insertion order

type patchState struct {
	Versions [11]string // UUID order = enrollment.ids() followed by patchIDs
	Current  int64
	Applied  bool
}

type patchCut struct {
	Enrollment patchEnrollment
	Nonce      [16]byte
	Stage      cycleCut
	Added      patchIDs
}

func (p patchCut) name(i int) string {
	return [...]string{"fa", "fb"}[i] + hex.EncodeToString(p.Nonce[:6])
}

func (p patchCut) valid() bool {
	if !p.Enrollment.valid() || p.Stage > cutRemoved {
		return false
	}
	if p.Stage == cutBefore {
		return p.Added == (patchIDs{})
	}
	return p.Nonce != [16]byte{} && uniqueOVSIDs(append(p.Enrollment.ids(), p.Added[:]...)...)
}

func (p patchCut) rows() []string {
	if p.Stage == cutInserted {
		return append(p.Enrollment.ids(), p.Added[:]...)
	}
	return p.Enrollment.ids()
}

func patchTable(i int) string {
	return [...]string{"Open_vSwitch", "Bridge", "Port", "Interface", "Bridge", "Port", "Interface", "Interface", "Port", "Interface", "Port"}[i]
}

func patchMap(k, v string) []any { return []any{"map", []any{[]any{k, v}}} }
func patchEmptyMap() []any       { return []any{"map", []any{}} }

func (p patchCut) patchRows(i int, iface any) (ovsOp, ovsOp) {
	claim := digest(struct {
		Enrollment patchEnrollment
		Nonce      [16]byte
	}{p.Enrollment, p.Nonce})
	tags := patchMap("fnos-lxc-isolated-claim", hex.EncodeToString(claim[:]))
	// Both peers are freshly created in one commit. Neither maps to a
	// kernel interface. A single unpaired patch is not a working test.
	a := ovsOp{"name": p.name(i), "type": "patch", "options": patchMap("peer", p.name(1-i)), "external_ids": tags}
	b := ovsOp{"name": p.name(i), "interfaces": iface, "tag": 4094, "vlan_mode": "access", "protected": true,
		"external_ids": tags, "trunks": emptySet(), "cvlans": emptySet(), "fake_bridge": false, "bond_mode": emptySet(), "lacp": emptySet()}
	return a, b
}

func (p patchCut) expected() []ovsOp {
	e := p.Enrollment
	rows := []ovsOp{{"bridges": pairSet(e.Local[0].Bridge, e.Local[1].Bridge), "manager_options": emptySet(), "next_cfg": e.Sequence + int64(p.Stage)}}
	for i, b := range e.Local {
		ports := uuidAtom(b.Port)
		if p.Stage == cutInserted {
			ports = pairSet(b.Port, p.Added[2*i+1])
		}
		name := patchBridge(i)
		rows = append(rows,
			ovsOp{"name": name, "ports": ports, "fail_mode": "secure", "datapath_type": "system", "controller": emptySet(),
				"mirrors": emptySet(), "netflow": emptySet(), "sflow": emptySet(), "ipfix": emptySet(), "flood_vlans": emptySet(),
				"stp_enable": false, "rstp_enable": false, "auto_attach": emptySet(), "other_config": patchMap("hwaddr", b.MAC),
				"external_ids": patchMap("fnos-lxc-purpose", "isolated-patch-v1")},
			ovsOp{"name": name, "interfaces": uuidAtom(b.Interface), "tag": emptySet(), "vlan_mode": emptySet(),
				"trunks": emptySet(), "cvlans": emptySet(), "fake_bridge": false, "bond_mode": emptySet(), "lacp": emptySet()},
			ovsOp{"name": name, "type": "internal", "options": patchEmptyMap(), "ofport": 65534, "ifindex": b.Index, "mac_in_use": b.MAC, "error": emptySet()})
	}
	if p.Stage == cutInserted {
		for i := range e.Local {
			iface, port := p.patchRows(i, uuidAtom(p.Added[2*i]))
			rows = append(rows, iface, port)
		}
	}
	for i, id := range p.rows() {
		row := rows[i]
		row["_uuid"] = uuidAtom(id)
		// _version alone closes the gap *after* observing a cut. Also
		// reject foreign configuration already in place at first readback:
		// a new QoS reference must not be garbage-collected on our delete,
		// and an LLDP/BFD/CFM option can originate traffic on an empty bridge.
		switch patchTable(i) {
		case "Bridge":
			row["mcast_snooping_enable"] = false
			row["flow_tables"] = patchEmptyMap()
		case "Port":
			row["qos"], row["mac"], row["bond_active_slave"] = emptySet(), emptySet(), emptySet()
			row["bond_fake_iface"], row["bond_updelay"], row["bond_downdelay"] = false, 0, 0
			row["other_config"] = patchEmptyMap()
			if i < 7 {
				row["protected"] = false
				row["external_ids"] = patchEmptyMap()
			}
		case "Interface":
			row["bfd"], row["lldp"], row["other_config"] = patchEmptyMap(), patchEmptyMap(), patchEmptyMap()
			row["cfm_mpid"], row["mac"], row["mtu_request"], row["ofport_request"] = emptySet(), emptySet(), emptySet(), emptySet()
			row["ingress_policing_rate"], row["ingress_policing_burst"] = 0, 0
			row["ingress_policing_kpkts_rate"], row["ingress_policing_kpkts_burst"] = 0, 0
			if i < 7 {
				row["external_ids"] = patchEmptyMap()
			}
		}
	}
	return rows
}

// Check the full table population and all projected values atomically.
// In particular no extra Interface (including another patch peer), Port,
// Mirror, Bridge or external controller may coexist with the enrollment.
// Every CAS uses the fresh _version of every referenced row.
func (p patchCut) guards(s *patchState) []ovsOp {
	ids := p.rows()
	rows := p.expected()
	var ops []ovsOp
	for _, table := range []string{"Open_vSwitch", "Bridge", "Port", "Interface", "Mirror", "Controller", "Manager"} {
		var inventory []ovsOp
		for i, id := range ids {
			if patchTable(i) == table {
				inventory = append(inventory, ovsOp{"_uuid": uuidAtom(id)})
			}
		}
		ops = append(ops, waitRows(table, []any{}, inventory...))
	}
	for i, row := range rows {
		if s != nil {
			row["_version"] = uuidAtom(s.Versions[i])
			if i == 0 {
				row["cur_cfg"] = s.Current
			}
		}
		ops = append(ops, waitRows(patchTable(i), match("_uuid", row["_uuid"]), row))
	}
	return ops
}

func (p patchCut) selectCut(id string) ([]byte, error) {
	if !p.valid() || !validID(id) {
		return nil, ErrActivationTopology
	}
	params := []any{"Open_vSwitch"}
	for _, op := range p.guards(nil) {
		params = append(params, op)
	}
	for i, uuid := range p.rows() {
		cols := []string{"_uuid", "_version"}
		if i == 0 {
			cols = append(cols, "cur_cfg")
		}
		if i == 7 || i == 9 {
			cols = append(cols, "ofport", "error")
		}
		params = append(params, readSelection{"select", patchTable(i), match("_uuid", uuidAtom(uuid)), cols})
	}
	return json.Marshal(ovsOp{"method": "transact", "id": id, "params": params})
}

func (p patchCut) stateValid(s patchState) bool {
	if !p.valid() {
		return false
	}
	count := len(p.rows())
	expected := p.Enrollment.Sequence + int64(p.Stage)
	return (s.Current == expected || (p.Stage != cutBefore && s.Current == expected-1 && !s.Applied)) &&
		(count == 11 || s.Versions[7] == "" && s.Versions[8] == "" && s.Versions[9] == "" && s.Versions[10] == "") &&
		uniqueOVSIDs(append(p.rows(), s.Versions[:count]...)...)
}

func (p patchCut) observed(id string, raw []byte) (patchState, error) {
	var none patchState
	obj, err := strictActivationObject(raw)
	result, ok := obj["result"].([]any)
	remote, present := obj["error"]
	if err != nil || !p.valid() || !validID(id) || len(obj) != 3 || obj["id"] != id || !present || remote != nil || !ok || len(result) != len(p.guards(nil))+len(p.rows()) {
		return none, ErrActivationTopology
	}
	for _, v := range result[:len(p.guards(nil))] {
		if w, ok := v.(ovsOp); !ok || len(w) != 0 {
			return none, ErrActivationTopology
		}
	}
	selected := result[len(p.guards(nil)):]
	s := patchState{Applied: true}
	for i, uuid := range p.rows() {
		part, ok := selected[i].(ovsOp)
		rs, good := part["rows"].([]any)
		if !ok || len(part) != 1 || !good || len(rs) != 1 {
			return none, ErrActivationTopology
		}
		r, ok := rs[0].(ovsOp)
		if !ok {
			return none, ErrActivationTopology
		}
		if i == 0 {
			cur, ok := r["cur_cfg"].(json.Number)
			if !ok {
				return none, ErrActivationTopology
			}
			s.Current, err = cur.Int64()
			if err != nil {
				return none, ErrActivationTopology
			}
			s.Applied = s.Current == p.Enrollment.Sequence+int64(p.Stage)
			delete(r, "cur_cfg")
		}
		if i == 7 || i == 9 {
			// Always retain exact ownership for safe removal on a switchd
			// failure, but do not count an empty/error port as applied.
			port, hasPort := r["ofport"]
			status, hasError := r["error"]
			if !hasPort || !hasError {
				return none, ErrActivationTopology
			}
			n, integer := port.(json.Number)
			number, e := n.Int64()
			s.Applied = s.Applied && integer && e == nil && number > 0 && number < 0xff00 && reflect.DeepEqual(status, emptySet())
			delete(r, "ofport")
			delete(r, "error")
		}
		s.Versions[i], ok = cycleRow(part, ovsOp{"_uuid": uuidAtom(uuid)}, false)
		if !ok {
			return none, ErrActivationTopology
		}
	}
	if !p.stateValid(s) {
		return none, ErrActivationTopology
	}
	return s, nil
}

func (p patchCut) mutation(s patchState) (portTransaction, error) {
	if !p.stateValid(s) || p.Nonce == [16]byte{} || p.Stage == cutRemoved || (p.Stage == cutBefore && !s.Applied) {
		return portTransaction{}, ErrActivationTopology
	}
	ops := p.guards(&s)
	action := "insert"
	for i, b := range p.Enrollment.Local {
		var ref any
		if p.Stage == cutBefore {
			aName, bName := "in"+p.name(i), "p"+p.name(i)
			iface, port := p.patchRows(i, []any{"named-uuid", aName})
			ops = append(ops, ovsOp{"op": "insert", "table": "Interface", "uuid-name": aName, "row": iface},
				ovsOp{"op": "insert", "table": "Port", "uuid-name": bName, "row": port})
			ref = []any{"named-uuid", bName}
		} else {
			action = "delete"
			ref = uuidAtom(p.Added[2*i+1])
		}
		ops = append(ops, ovsOp{"op": "mutate", "table": "Bridge", "where": match("_uuid", uuidAtom(b.Bridge)),
			"mutations": []any{[]any{"ports", action, ref}}})
		if p.Stage == cutInserted {
			ops = append(ops, ovsOp{"op": "delete", "table": "Port", "where": match("_uuid", ref)},
				ovsOp{"op": "delete", "table": "Interface", "where": match("_uuid", uuidAtom(p.Added[2*i]))})
		}
		want := any(uuidAtom(b.Port))
		if p.Stage == cutBefore {
			want = []any{"set", []any{uuidAtom(b.Port), ref}}
		}
		ops = append(ops, waitRows("Bridge", match("_uuid", uuidAtom(b.Bridge)), ovsOp{"ports": want}))
	}
	db := match("_uuid", uuidAtom(p.Enrollment.Database))
	ops = append(ops, ovsOp{"op": "mutate", "table": "Open_vSwitch", "where": db, "mutations": []any{[]any{"next_cfg", "+=", 1}}},
		waitRows("Open_vSwitch", db, ovsOp{"next_cfg": p.Enrollment.Sequence + int64(p.Stage) + 1}), ovsOp{"op": "commit", "durable": true})
	return encodePortOperations(portIntent{}, ops, p.Stage == cutInserted)
}

func (p patchCut) advance(s patchState, raw []byte) (patchCut, error) {
	tx, err := p.mutation(s)
	if err != nil {
		return patchCut{}, err
	}
	ids, err := tx.mutationIDs(raw)
	if err != nil {
		return patchCut{}, ErrPending
	}
	switch p.Stage {
	case cutBefore:
		if len(ids) != 4 {
			return patchCut{}, ErrPending
		}
		copy(p.Added[:], ids)
	case cutInserted:
		if len(ids) != 0 {
			return patchCut{}, ErrPending
		}
	default:
		return patchCut{}, ErrPending
	}
	p.Stage++
	if !p.valid() {
		return patchCut{}, ErrPending
	}
	return p, nil
}
