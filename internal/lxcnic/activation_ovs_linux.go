package lxcnic

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxActivationReply = 32 << 10

// One RFC 7047 transaction consisting exclusively of fixed, UUID-scoped
// select operations. There is no caller-controlled table, column or verb.
type readSelection struct {
	Op      string   `json:"op"`
	Table   string   `json:"table"`
	Where   []any    `json:"where"`
	Columns []string `json:"columns"`
}
type switchState struct {
	Versions [6]string
	Sequence int64
}

func uuidAtom(s string) []any   { return []any{"uuid", s} }
func pairSet(a, b string) []any { return []any{"set", []any{uuidAtom(a), uuidAtom(b)}} }
func emptySet() []any           { return []any{"set", []any{}} }
func integer(n int) json.Number { return json.Number(strconv.Itoa(n)) }

// Exactly two single-member access ports. Unknown, implicit or tagged modes,
// mirrors, additional memberships, failed links, tunnels and controller-owned
// bridges are not evidence of this narrow topology.
func fixedRows(p AccessPin) [6]map[string]any {
	var mode any = p.FailMode
	if p.FailMode == "" {
		mode = emptySet()
	}
	port := func(m AccessMember) map[string]any {
		return map[string]any{"_uuid": uuidAtom(m.PortUUID), "name": m.Name, "interfaces": uuidAtom(m.InterfaceUUID),
			"tag": integer(int(m.AccessVLAN)), "vlan_mode": "access", "trunks": emptySet(), "cvlans": emptySet(),
			"fake_bridge": false, "protected": false, "bond_mode": emptySet(), "lacp": emptySet()}
	}
	iface := func(m AccessMember, kind string) map[string]any {
		return map[string]any{"_uuid": uuidAtom(m.InterfaceUUID), "name": m.Name, "type": kind, "ifindex": integer(m.IfIndex),
			"ofport": integer(m.OFPort), "link_state": "up", "admin_state": "up", "error": emptySet(),
			"mtu": integer(p.MTU), "mac_in_use": m.MAC}
	}
	return [6]map[string]any{
		{"_uuid": uuidAtom(p.DatabaseUUID)},
		{"_uuid": uuidAtom(p.BridgeUUID), "name": p.Local.Name, "ports": pairSet(p.Local.PortUUID, p.Uplink.PortUUID),
			"controller": emptySet(), "fail_mode": mode, "datapath_type": p.DatapathType, "mirrors": emptySet(),
			"sflow": emptySet(), "ipfix": emptySet(), "netflow": emptySet(), "flood_vlans": emptySet(),
			"stp_enable": false, "rstp_enable": false, "auto_attach": emptySet()},
		port(p.Local), iface(p.Local, "internal"), port(p.Uplink), iface(p.Uplink, p.UplinkType),
	}
}

func accessTable(i int) string {
	return [...]string{"Open_vSwitch", "Bridge", "Port", "Interface", "Port", "Interface"}[i]
}

func selectOnly(p AccessPin, id string) ([]byte, error) {
	if !p.valid() || !validID(id) {
		return nil, ErrActivationTopology
	}
	params := []any{"Open_vSwitch"}
	for i, row := range fixedRows(p) {
		cols := []string{"_version"}
		for key := range row {
			cols = append(cols, key)
		}
		where := []any{[]any{"_uuid", "==", row["_uuid"]}}
		if i == 0 {
			cols = append(cols, "cur_cfg", "next_cfg")
			// Prove membership without returning unrelated bridge identities.
			where = append(where, []any{"bridges", "includes", uuidAtom(p.BridgeUUID)})
		} else {
			where = append(where, []any{"name", "==", row["name"]})
		}
		slices.Sort(cols)
		params = append(params, readSelection{"select", accessTable(i), where, cols})
	}
	return json.Marshal(struct {
		Method string `json:"method"`
		Params []any  `json:"params"`
		ID     string `json:"id"`
	}{"transact", params, id})
}

// The standard JSON object decoder silently accepts duplicate keys. Reject
// them even in nested row objects, along with oversized or deeply nested data.
func activationValue(d *json.Decoder, depth int, budget *int) (any, error) {
	*budget--
	if depth > 12 || *budget < 0 {
		return nil, ErrActivationTopology
	}
	t, err := d.Token()
	if err != nil {
		return nil, ErrActivationTopology
	}
	switch t {
	case json.Delim('{'):
		m := map[string]any{}
		for d.More() {
			key, err := d.Token()
			s, ok := key.(string)
			if err != nil || !ok || len(s) > 40 {
				return nil, ErrActivationTopology
			}
			if _, dup := m[s]; dup {
				return nil, ErrActivationTopology
			}
			m[s], err = activationValue(d, depth+1, budget)
			if err != nil {
				return nil, err
			}
		}
		if end, err := d.Token(); err != nil || end != json.Delim('}') {
			return nil, ErrActivationTopology
		}
		return m, nil
	case json.Delim('['):
		arr := []any{}
		for d.More() {
			v, err := activationValue(d, depth+1, budget)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		if end, err := d.Token(); err != nil || end != json.Delim(']') {
			return nil, ErrActivationTopology
		}
		return arr, nil
	}
	if s, ok := t.(string); ok && len(s) > 128 {
		return nil, ErrActivationTopology
	}
	return t, nil
}
func strictActivationObject(b []byte) (map[string]any, error) {
	if len(b) == 0 || len(b) > maxActivationReply || !utf8.Valid(b) {
		return nil, ErrActivationTopology
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	budget := 512
	x, err := activationValue(d, 0, &budget)
	m, ok := x.(map[string]any)
	if err != nil || !ok || len(bytes.TrimSpace(b[d.InputOffset():])) != 0 {
		return nil, ErrActivationTopology
	}
	return m, nil
}

func verifySwitch(b []byte, id string, p AccessPin) (switchState, error) {
	var none, state switchState
	obj, err := strictActivationObject(b)
	if err != nil || !p.valid() || !validID(id) || len(obj) != 3 || obj["id"] != id {
		return none, ErrActivationTopology
	}
	if remote, ok := obj["error"]; !ok || remote != nil {
		return none, ErrActivationTopology
	}
	result, ok := obj["result"].([]any)
	if !ok || len(result) != 6 {
		return none, ErrActivationTopology
	}
	for i, want := range fixedRows(p) {
		object, ok := result[i].(map[string]any)
		if !ok || len(object) != 1 {
			return none, ErrActivationTopology
		}
		rows, ok := object["rows"].([]any)
		if !ok || len(rows) != 1 {
			return none, ErrActivationTopology
		}
		got, ok := rows[0].(map[string]any)
		if !ok {
			return none, ErrActivationTopology
		}
		version, ok := got["_version"].([]any)
		if !ok || len(version) != 2 || version[0] != "uuid" {
			return none, ErrActivationTopology
		}
		serial, ok := version[1].(string)
		if !ok || !validOVSID(serial) {
			return none, ErrActivationTopology
		}
		state.Versions[i] = serial
		delete(got, "_version")
		if i == 0 {
			cur, a := got["cur_cfg"].(json.Number)
			next, b := got["next_cfg"].(json.Number)
			seq, err := cur.Int64()
			if !a || !b || cur != next || err != nil || seq <= 0 {
				return none, ErrActivationTopology
			}
			state.Sequence = seq
			delete(got, "cur_cfg")
			delete(got, "next_cfg")
		}
		if i == 1 && reflect.DeepEqual(got["ports"], pairSet(p.Uplink.PortUUID, p.Local.PortUUID)) {
			got["ports"] = want["ports"] // OVSDB set order is not significant.
		}
		if !reflect.DeepEqual(got, want) {
			return none, ErrActivationTopology
		}
	}
	return state, nil
}

// OVSDB uses a JSON stream, not HTTP. Read one bounded response to our
// random ID; reject extra buffered content and never reuse the connection.
func readSwitchFrame(in io.Reader) ([]byte, error) {
	var raw json.RawMessage
	d := json.NewDecoder(io.LimitReader(in, maxActivationReply+1))
	if d.Decode(&raw) != nil || d.InputOffset() > maxActivationReply {
		return nil, ErrActivationTopology
	}
	extra, err := io.ReadAll(d.Buffered())
	if err != nil || strings.TrimSpace(string(extra)) != "" {
		return nil, ErrActivationTopology
	}
	return raw, nil
}

func readSwitchReply(in io.Reader, id string, p AccessPin) (switchState, error) {
	raw, err := readSwitchFrame(in)
	if err != nil {
		return switchState{}, err
	}
	return verifySwitch(raw, id, p)
}
