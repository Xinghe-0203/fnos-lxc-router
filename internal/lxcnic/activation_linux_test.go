package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcprobe"
)

// No platform socket, packet, actual interface, daemon or lifecycle command
// is used. Keep the simulated OVSDB response independent of the query builder.
func rowID(n int) string { return fmt.Sprintf("10112233-4455-4677-89ab-%012d", n) }
func labPin() AccessPin {
	return AccessPin{DatabaseUUID: rowID(1), BridgeUUID: rowID(2), MTU: 1500, UplinkType: "system",
		Local:  AccessMember{"fnlab0", rowID(3), rowID(4), "02:10:20:30:40:50", 44, 7, 65534},
		Uplink: AccessMember{"eno1", rowID(5), rowID(6), "02:10:20:30:40:51", 88, 12, 1}}
}
func labAnchor() lxcprobe.SelectedBridge {
	txt := rowID(2) + "\n[]\n[]\n\"\"\n[" + rowID(3) + ", " + rowID(5) + "]\n" + rowID(4) + "\ninternal\n7\n"
	return lxcprobe.SelectedBridge{Name: "fnlab0", IfIndex: 7, MTU: 1500, Fingerprint: sha256.Sum256([]byte(txt))}
}

func labDB() map[string]any {
	atom := func(i int) any { return []any{"uuid", rowID(i)} }
	empty := []any{"set", []any{}}
	port := func(i int, name string, vlan int) map[string]any {
		return map[string]any{"_uuid": atom(i), "name": name, "tag": vlan, "vlan_mode": "access",
			"trunks": empty, "cvlans": empty, "interfaces": atom(i + 1), "fake_bridge": false,
			"protected": false, "bond_mode": empty, "lacp": empty}
	}
	iface := func(i int, name, kind, mac string, index, of int) map[string]any {
		return map[string]any{"_uuid": atom(i), "name": name, "type": kind, "ifindex": index,
			"admin_state": "up", "link_state": "up", "ofport": of, "error": empty, "mtu": 1500, "mac_in_use": mac}
	}
	values := []map[string]any{
		{"_uuid": atom(1), "cur_cfg": 41, "next_cfg": 41},
		{"_uuid": atom(2), "name": "fnlab0", "datapath_type": "", "controller": empty, "fail_mode": empty,
			"ports": []any{"set", []any{atom(5), atom(3)}}, "mirrors": empty, "flood_vlans": empty, "auto_attach": empty,
			"sflow": empty, "ipfix": empty, "netflow": empty, "stp_enable": false, "rstp_enable": false},
		port(3, "fnlab0", 44), iface(4, "fnlab0", "internal", "02:10:20:30:40:50", 7, 65534),
		port(5, "eno1", 88), iface(6, "eno1", "system", "02:10:20:30:40:51", 12, 1),
	}
	result := []any{}
	for i, item := range values {
		item["_version"] = atom(i + 101)
		result = append(result, map[string]any{"rows": []any{item}})
	}
	return map[string]any{"result": result, "error": nil, "id": testID}
}
func row(db map[string]any, i int) map[string]any {
	return db["result"].([]any)[i].(map[string]any)["rows"].([]any)[0].(map[string]any)
}
func frame(db map[string]any) []byte {
	b, err := json.Marshal(db)
	if err != nil {
		panic(err)
	}
	return b
}

type simulatedAccess struct {
	t                    *testing.T
	m                    *Manager
	lease                *lease
	reads                int
	hook                 func(int)
	changed, unavailable bool
}

func (s *simulatedAccess) sample(ctx context.Context, p AccessPin) ([32]byte, error) {
	s.t.Helper()
	if !s.lease.held || ctx.Err() != nil || p != labPin() {
		s.t.Fatal("observation outside exact stopped lease")
	}
	if lock, err := s.m.store.lock(); err != ErrBusy {
		if lock != nil {
			lock.close()
		}
		s.t.Fatal("profile was not held before the stopped lease")
	}
	s.reads++
	if s.hook != nil {
		s.hook(s.reads)
	}
	if s.unavailable {
		return [32]byte{}, errors.New("private switch names and paths")
	}
	reply := labDB()
	if s.changed && s.reads == 2 {
		row(reply, 5)["_version"] = uuidAtom(rowID(199))
	}
	state, err := readSwitchReply(bytes.NewReader(frame(reply)), testID, p)
	if err != nil {
		return [32]byte{}, err
	}
	return digest(state), nil
}

func stagedAccess(t *testing.T) (*Manager, *lease, Receipt, *simulatedAccess) {
	t.Helper()
	m, l, r := fixture(t)
	m.observe = func(ctx context.Context, bridge string, n guest.Network) (lxcprobe.SelectedBridge, error) {
		if !l.held || bridge != r.Bridge || guest.Validate(n) != nil || ctx.Err() != nil {
			t.Fatal("wrong bridge or invalid lease")
		}
		return labAnchor(), nil
	}
	receipt, err := m.Stage(t.Context(), r, approve)
	check(t, err)
	return m, l, receipt, &simulatedAccess{t: t, m: m, lease: l}
}

func TestPreflightActivationAlwaysBlocked(t *testing.T) {
	m, l, r, probe := stagedAccess(t)
	if labPin().anchor() != labAnchor() {
		t.Fatal("historical anchor reconstruction")
	}
	path := filepath.Join(m.store.dir, testID+".json")
	record, err := os.ReadFile(path)
	check(t, err)
	original, err := os.Lstat(path)
	check(t, err)
	config := filepath.Join(filepath.Dir(m.store.dir), "instances", testID, "config")
	origConfig, err := os.Lstat(config)
	check(t, err)
	result, err := m.preflight(t.Context(), r, labPin(), probe)
	if !errors.Is(err, ErrActivationDisabled) || result.Observation == [32]byte{} || probe.reads != 2 || l.held {
		t.Fatal("no honest blocked outcome", err)
	}
	if result.Blockers != [3]string{"runtime-empty-network-only", "separate-ovs-port-and-vlan-steps", "missing-owned-loss-of-management-rollback"} {
		t.Fatal("missing blocker")
	}
	current, err := m.Current(t.Context(), testID)
	check(t, err)
	if current != r {
		t.Fatal("modified stored receipt")
	}
	after, err := os.Lstat(path)
	check(t, err)
	data, err := os.ReadFile(path)
	check(t, err)
	if !os.SameFile(original, after) || !bytes.Equal(record, data) || !original.ModTime().Equal(after.ModTime()) {
		t.Fatal("changed detached record")
	}
	now, err := os.Lstat(config)
	check(t, err)
	data, err = os.ReadFile(config)
	check(t, err)
	if !os.SameFile(origConfig, now) || !origConfig.ModTime().Equal(now.ModTime()) || string(data) != "lxc.net.0.type = empty\n" {
		t.Fatal("changed immutable config")
	}
	files, err := os.ReadDir(m.store.dir)
	check(t, err)
	if len(files) != 1 {
		t.Fatal("unexpected write")
	}
}

func TestActivationRefusesUnstableProfile(t *testing.T) {
	for _, name := range []string{"wrong-owner", "revision", "running", "lease-postcheck", "lease-repeat", "no-callback", "uci", "later-uci", "tag", "local-port", "changed-anchor", "receipt", "withdrawn", "pending", "private-replaced", "peer-failure", "versions", "cancel", "pre-cancel", "record-rewritten"} {
		t.Run(name, func(t *testing.T) {
			m, l, r, probe := stagedAccess(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p := labPin()
			mutateGuest := func() { check(t, os.WriteFile(filepath.Join(l.root, "etc/config/dhcp"), []byte("other"), 0600)) }
			switch name {
			case "wrong-owner":
				l.id[0]++
			case "revision":
				l.rev += 2
			case "running":
				l.active = true
			case "lease-postcheck":
				l.postFailsAt = l.calls + 1
			case "lease-repeat":
				l.duplicate = true
			case "no-callback":
				l.skip = true
			case "uci":
				mutateGuest()
			case "later-uci":
				probe.hook = func(i int) {
					if i == 2 {
						mutateGuest()
					}
				}
			case "tag":
				p.Uplink.AccessVLAN = 89
			case "local-port":
				p.Local.PortUUID = rowID(66)
			case "changed-anchor":
				probe.hook = func(i int) {
					if i == 1 {
						m.observe = func(context.Context, string, guest.Network) (lxcprobe.SelectedBridge, error) {
							a := labAnchor()
							a.IfIndex++
							return a, nil
						}
					}
				}
			case "receipt":
				r.Digest[0] ^= 1
			case "withdrawn":
				_, err := m.Withdraw(ctx, r)
				check(t, err)
			case "pending":
				check(t, os.WriteFile(filepath.Join(m.store.dir, ".pending"), nil, 0600))
			case "private-replaced":
				probe.hook = func(i int) {
					if i == 1 {
						check(t, os.Rename(m.store.dir, m.store.dir+".old"))
						check(t, os.Mkdir(m.store.dir, 0700))
					}
				}
			case "peer-failure":
				probe.unavailable = true
			case "versions":
				probe.changed = true
			case "cancel":
				probe.hook = func(i int) {
					if i == 1 {
						cancel()
					}
				}
			case "pre-cancel":
				cancel()
			case "record-rewritten":
				probe.hook = func(i int) {
					if i == 1 {
						check(t, os.WriteFile(filepath.Join(m.store.dir, testID+".json"), []byte("invalid"), 0600))
					}
				}
			}
			result, err := m.preflight(ctx, r, p, probe)
			if err == nil || errors.Is(err, ErrActivationDisabled) || result != (BlockedActivation{}) || strings.Contains(err.Error(), "private switch") {
				t.Fatal("ambiguous evidence accepted or leaked", err)
			}
			wantReads := map[string]int{
				"lease-postcheck": 2, "lease-repeat": 2, "later-uci": 2, "changed-anchor": 1,
				"private-replaced": 1, "peer-failure": 1, "versions": 2, "cancel": 1, "record-rewritten": 1,
			}[name]
			if probe.reads != wantReads {
				t.Fatalf("expected %d read attempts, got %d", wantReads, probe.reads)
			}
		})
	}
}

func TestActivationSelectIsReadOnlyAndExactlyScoped(t *testing.T) {
	p := labPin()
	b, err := selectOnly(p, testID)
	check(t, err)
	db, err := strictActivationObject(b)
	check(t, err)
	args := db["params"].([]any)
	if len(db) != 3 || db["id"] != testID || db["method"] != "transact" || len(args) != 7 || args[0] != "Open_vSwitch" {
		t.Fatal("unexpected request")
	}
	ids := p.ids()
	for i, table := range []string{"Open_vSwitch", "Bridge", "Port", "Interface", "Port", "Interface"} {
		op := args[i+1].(map[string]any)
		if op["op"] != "select" || op["table"] != table || len(op) != 4 {
			t.Fatal("not a read-only row selector")
		}
		where := op["where"].([]any)
		if len(where) != 2 || fmt.Sprint(where[0]) != fmt.Sprintf("[_uuid == [uuid %s]]", ids[i]) {
			t.Fatal("unscoped request")
		}
		if i == 0 && fmt.Sprint(where[1]) != fmt.Sprintf("[bridges includes [uuid %s]]", p.BridgeUUID) {
			t.Fatal("floating bridge")
		}
		if i > 0 && fmt.Sprint(where[1]) != "[name == "+[]string{"", "fnlab0", "fnlab0", "fnlab0", "eno1", "eno1"}[i]+"]" {
			t.Fatal("unbound interface")
		}
		cols := op["columns"].([]any)
		keys := []string{}
		for _, field := range cols {
			keys = append(keys, field.(string))
		}
		if slices.Contains(keys, "auto_attach") != (table == "Bridge") {
			t.Fatal("Auto Attach must be checked on the bridge only")
		}
		if !slices.IsSorted(keys) || !slices.Contains(keys, "_uuid") || !slices.Contains(keys, "_version") || slices.Contains(keys, "external_ids") || slices.Contains(keys, "options") {
			t.Fatal("unexpected columns")
		}
	}
	state, err := readSwitchReply(bytes.NewReader(frame(labDB())), testID, p)
	check(t, err)
	if state.Sequence != 41 || state.Versions[5] != rowID(106) {
		t.Fatal("row version not bound")
	}
}
func TestActivationInputIsNotAnExecutableProfile(t *testing.T) {
	for _, mutate := range []func(*AccessPin){
		func(p *AccessPin) { p.Uplink.Name = "--help" },
		func(p *AccessPin) { p.Local.Name = "lo" },
		func(p *AccessPin) { p.Uplink.Name = "other;foo" },
		func(p *AccessPin) { p.Local.Name = p.Uplink.Name },
		func(p *AccessPin) { p.UplinkType = "patch" },
		func(p *AccessPin) { p.Uplink.PortUUID = p.Local.PortUUID },
		func(p *AccessPin) { p.DatabaseUUID = "00000000-0000-0000-0000-000000000000" },
		func(p *AccessPin) { p.Local.AccessVLAN = p.Uplink.AccessVLAN },
		func(p *AccessPin) { p.Local.AccessVLAN = 0 },
		func(p *AccessPin) { p.Uplink.AccessVLAN = 4095 },
		func(p *AccessPin) { p.Local.IfIndex = p.Uplink.IfIndex },
		func(p *AccessPin) { p.Local.OFPort = 2 },
		func(p *AccessPin) { p.Uplink.OFPort = 65534 },
		func(p *AccessPin) { p.Uplink.MAC = "ff:ff:ff:ff:ff:ff" },
		func(p *AccessPin) { p.FailMode = "secure" },
		func(p *AccessPin) { p.DatapathType = "netdev" },
		func(p *AccessPin) { p.MTU = 1000 },
	} {
		p := labPin()
		mutate(&p)
		if msg, err := selectOnly(p, testID); err == nil || msg != nil {
			t.Fatal("unsafe selector accepted")
		}
	}
	if msg, err := selectOnly(labPin(), "manual-id"); err == nil || msg != nil {
		t.Fatal("bad RPC ID")
	}
	m, _, r, _ := stagedAccess(t)
	r.Phase = Withdrawn
	if got, err := m.PreflightActivation(t.Context(), r, labPin()); err != ErrInvalid || got != (BlockedActivation{}) {
		t.Fatal("withdrawn input")
	}
}

func TestActivationRejectsUnknownOVSDBState(t *testing.T) {
	for _, tc := range []struct {
		index int
		key   string
		value any
	}{
		{0, "next_cfg", 42}, {0, "cur_cfg", "41"}, {0, "_uuid", uuidAtom(rowID(90))},
		{1, "name", "other"}, {1, "controller", uuidAtom(rowID(87))}, {1, "mirrors", uuidAtom(rowID(77))},
		{1, "auto_attach", uuidAtom(rowID(88))}, {1, "auto_attach", nil},
		{1, "fail_mode", "secure"}, {1, "datapath_type", "netdev"}, {1, "flood_vlans", 88},
		{1, "ports", pairSet(rowID(3), rowID(3))}, {1, "ports", []any{"set", []any{uuidAtom(rowID(3)), uuidAtom(rowID(5)), uuidAtom(rowID(7))}}},
		{2, "tag", 88}, {2, "fake_bridge", true}, {2, "interfaces", uuidAtom(rowID(6))},
		{3, "ofport", 1}, {3, "ifindex", 10}, {3, "error", "unresolved"}, {3, "link_state", "down"},
		{4, "vlan_mode", "trunk"}, {4, "vlan_mode", emptySet()}, {4, "trunks", 88}, {4, "tag", 89},
		{4, "cvlans", 17}, {4, "bond_mode", "active-backup"}, {4, "lacp", "active"},
		{4, "interfaces", pairSet(rowID(6), rowID(8))}, {4, "_uuid", uuidAtom(rowID(7))},
		{5, "mac_in_use", "02:10:20:30:40:77"}, {5, "mtu", 1400}, {5, "type", "patch"}, {5, "ifindex", 13},
		{5, "_version", uuidAtom("invalid")}, {5, "admin_state", "down"}, {5, "foreign", true},
	} {
		db := labDB()
		row(db, tc.index)[tc.key] = tc.value
		if state, err := verifySwitch(frame(db), testID, labPin()); err != ErrActivationTopology || state != (switchState{}) {
			t.Fatal("bad OVS row accepted", tc.index, tc.key)
		}
	}
	for _, mutate := range []func(map[string]any){
		func(m map[string]any) { m["id"] = "00" },
		func(m map[string]any) { m["error"] = "unknown reply" },
		func(m map[string]any) { delete(m, "error") },
		func(m map[string]any) { m["result"] = m["result"].([]any)[:5] },
		func(m map[string]any) { delete(row(m, 1), "auto_attach") },
		func(m map[string]any) { delete(row(m, 4), "tag") },
		func(m map[string]any) { m["result"].([]any)[5].(map[string]any)["rows"] = []any{} },
		func(m map[string]any) { m["result"].([]any)[5].(map[string]any)["rows"] = []any{row(m, 5), row(m, 5)} },
		func(m map[string]any) { m["result"].([]any)[1].(map[string]any)["error"] = "missing" },
	} {
		m := labDB()
		mutate(m)
		if _, err := verifySwitch(frame(m), testID, labPin()); err == nil {
			t.Fatal("ambiguous response accepted")
		}
	}
	b := frame(labDB())
	for _, bad := range [][]byte{
		nil, b[:len(b)-1], append(bytes.Clone(b), []byte("{}")...),
		bytes.Replace(b, []byte("\"tag\":88"), []byte("\"tag\":88,\"tag\":88"), 1),
		bytes.Replace(b, []byte("\"error\":null"), []byte("\"error\":null,\"error\":null"), 1),
		append(bytes.Repeat([]byte(" "), maxActivationReply), b...),
		[]byte(strings.Repeat("[", 20) + strings.Repeat("]", 20)),
		[]byte(strings.Repeat("[0,", 550) + strings.Repeat("0]", 550)),
	} {
		if _, err := readSwitchReply(bytes.NewReader(bad), testID, labPin()); err == nil {
			t.Fatal("ambiguous framing accepted")
		}
	}
}
func TestActivationKernelFixtures(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	check(t, err)
	defer root.Close()
	p := labPin()
	set := func(name, v string) { check(t, os.WriteFile(filepath.Join(dir, name), []byte(v+"\n"), 0600)) }
	fields := map[string]string{"type": "1", "ifindex": "12", "mtu": "1500", "carrier": "1", "operstate": "up", "address": "02:10:20:30:40:51"}
	for k, v := range fields {
		set(k, v)
	}
	ok := func() bool { return kernelMatches(t.Context(), root, p.Uplink, p.MTU) }
	if !ok() {
		t.Fatal("valid mock interface rejected")
	}
	for k, v := range fields {
		set(k, v+"0")
		if ok() {
			t.Fatal("changed kernel field accepted", k)
		}
		set(k, v)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if kernelMatches(ctx, root, p.Uplink, p.MTU) {
		t.Fatal("cancellation ignored")
	}
	check(t, os.Rename(filepath.Join(dir, "address"), filepath.Join(dir, "other")))
	check(t, os.Symlink("other", filepath.Join(dir, "address")))
	if ok() {
		t.Fatal("symlinked kernel field accepted")
	}
}

func FuzzActivationResponse(f *testing.F) {
	f.Add(frame(labDB()))
	f.Add([]byte("{}"))
	f.Add([]byte("[[\"set\",[]]]"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > maxActivationReply+512 {
			return
		}
		got, err := readSwitchReply(bytes.NewReader(b), testID, labPin())
		if err != nil && got != (switchState{}) {
			t.Fatal("partial result")
		}
	})
}
