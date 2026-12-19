//go:build linux && ovsfixture

package lxcnic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Isolated in-process OVSDB engine in its own unprivileged process.
// The driver has no database file, daemon, socket, or network backend.
func privateDB(t *testing.T) func([]byte) []byte {
	t.Helper()
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		t.Fatal("run unprivileged")
	}
	tools := os.Getenv("OVSDB_FIXTURE_TOOLS")
	if !filepath.IsAbs(tools) {
		t.Fatal("set OVSDB_FIXTURE_TOOLS to the verified private tools directory")
	}
	schema := filepath.Join(tools, "bin/vswitch.ovsschema")
	schemaBytes, err := os.ReadFile(schema)
	check(t, err)
	if fmt.Sprintf("%x", sha256.Sum256(schemaBytes)) != "35663bcb750d28f743d95039bde4eed1eee3324791a8981cde31c7e1829b2232" {
		t.Fatal("not the pinned OVS 3.5.0 schema")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, filepath.Join(tools, "ovs-memory"), schema)
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"HOME=" + cmd.Dir, "TMPDIR=" + cmd.Dir}
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	check(t, err)
	out, err := cmd.StdoutPipe()
	check(t, err)
	check(t, cmd.Start())
	t.Cleanup(func() {
		_ = in.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	})
	scanner := bufio.NewScanner(out)
	return func(msg []byte) []byte {
		t.Helper()
		var x struct {
			Method string
			ID     string
			Params json.RawMessage
		}
		check(t, json.Unmarshal(msg, &x))
		if x.Method != "transact" || x.ID == "" {
			t.Fatal("bad method")
		}
		_, err := in.Write(append(x.Params, '\n'))
		check(t, err)
		if !scanner.Scan() {
			t.Fatalf("missing engine reply: %v", scanner.Err())
		}
		return frame(ovsOp{"id": x.ID, "error": nil, "result": json.RawMessage(scanner.Bytes())})
	}
}

func engineNamed(s string) []any { return []any{"named-uuid", s} }
func engineInsert(table, s string, row ovsOp) ovsOp {
	return ovsOp{"op": "insert", "table": table, "uuid-name": s, "row": row}
}
func engineUpdate(table, id string, row ovsOp) ovsOp {
	return ovsOp{"op": "update", "table": table, "where": match("_uuid", uuidAtom(id)), "row": row}
}

func engineLab(t *testing.T) (func([]byte) []byte, func(...ovsOp) []any, AccessPin) {
	t.Helper()
	call := privateDB(t)
	transact := func(ops ...ovsOp) []any {
		t.Helper()
		params := []any{"Open_vSwitch"}
		for _, op := range ops {
			params = append(params, op)
		}
		raw := call(frame(ovsOp{"method": "transact", "params": params, "id": "fixture"}))
		var obj ovsOp
		check(t, json.Unmarshal(raw, &obj))
		if obj["error"] != nil {
			t.Fatalf("fixture rpc: %s", raw)
		}
		result := obj["result"].([]any)
		if len(result) != len(ops) {
			t.Fatalf("commit failed: %s", raw)
		}
		for _, r := range result {
			if r == nil || r.(ovsOp)["error"] != nil {
				t.Fatalf("fixture setup failed: %s", raw)
			}
		}
		return result
	}
	p := labPin()
	// Only synthetic rows; no actual network device exists.
	iface := func(m AccessMember, kind string) ovsOp {
		return ovsOp{"name": m.Name, "type": kind, "ifindex": m.IfIndex, "ofport": m.OFPort, "mtu": p.MTU, "mac_in_use": m.MAC, "admin_state": "up", "link_state": "up"}
	}
	port := func(m AccessMember, ref string) ovsOp {
		return ovsOp{"name": m.Name, "interfaces": engineNamed(ref), "vlan_mode": "access", "tag": m.AccessVLAN}
	}
	created := transact(engineInsert("Interface", "local", iface(p.Local, "internal")), engineInsert("Interface", "up", iface(p.Uplink, "system")),
		engineInsert("Port", "lp", port(p.Local, "local")), engineInsert("Port", "upstream", port(p.Uplink, "up")),
		engineInsert("Bridge", "lab", ovsOp{"name": p.Local.Name, "ports": []any{"set", []any{engineNamed("lp"), engineNamed("upstream")}}}),
		engineInsert("Open_vSwitch", "db", ovsOp{"bridges": engineNamed("lab"), "next_cfg": 41, "cur_cfg": 41}))
	uid := func(n int) string { return created[n].(ovsOp)["uuid"].([]any)[1].(string) }
	p.DatabaseUUID, p.BridgeUUID = uid(5), uid(4)
	p.Local.PortUUID, p.Local.InterfaceUUID = uid(2), uid(0)
	p.Uplink.PortUUID, p.Uplink.InterfaceUUID = uid(3), uid(1)
	return call, transact, p
}

func TestOVSDBPrivateFixture(t *testing.T) {
	call, transact, p := engineLab(t)
	read := func() switchState {
		t.Helper()
		q, e := selectOnly(p, testID)
		check(t, e)
		raw := call(q)
		s, e := verifySwitch(raw, testID, p)
		if e != nil {
			t.Fatalf("read fixed: %v %s", e, raw)
		}
		return s
	}
	refused := func(tx portTransaction) {
		t.Helper()
		raw := call(tx.request)
		if !bytes.Contains(raw, []byte("timed out")) {
			t.Fatalf("CAS did not refuse: %s", raw)
		}
		if rows, e := tx.result(raw); e != ErrPending || rows != (ownedRows{}) {
			t.Fatal("negative result accepted")
		}
	}
	// A row can change and return to the same visible values; version CAS must still fail.
	before := read()
	stale, e := testPortIntent(t, p, before).attach()
	check(t, e)
	transact(engineUpdate("Port", p.Uplink.PortUUID, ovsOp{"tag": 77}))
	transact(engineUpdate("Port", p.Uplink.PortUUID, ovsOp{"tag": 88}))
	refused(stale)
	// Existing owner marker elsewhere must refuse a fresh attach even if the name is free.
	claim := testPortIntent(t, p, read())
	transact(engineUpdate("Port", p.Uplink.PortUUID, ovsOp{"external_ids": []any{"map", []any{claim.tags()[0]}}}))
	conflict, e := testPortIntent(t, p, read()).attach()
	check(t, e)
	refused(conflict)
	transact(engineUpdate("Port", p.Uplink.PortUUID, ovsOp{"external_ids": []any{"map", []any{}}}))
	i := testPortIntent(t, p, read())
	tx, e := i.attach()
	check(t, e)
	// Inject an impossible final wait after both inserts and both mutations:
	// OVS must undo even the already executed part of that transaction.
	var bad ovsOp
	check(t, json.Unmarshal(tx.request, &bad))
	ops := bad["params"].([]any)
	ops[len(ops)-2].(ovsOp)["rows"] = []any{ovsOp{"next_cfg": 999}}
	if reply := call(frame(bad)); !bytes.Contains(reply, []byte("timed out")) || read() != i.Before {
		t.Fatalf("incomplete atomic rollback: %s", reply)
	}
	raw := call(tx.request)
	rows, e := tx.result(raw)
	if e != nil {
		t.Fatalf("attach failed: %v %s", e, raw)
	}
	refused(tx)
	readRows := func(table string, cols ...string) []ovsOp {
		q := ovsOp{"op": "select", "table": table, "where": []any{}, "columns": cols}
		var result []ovsOp
		for _, row := range transact(q)[0].(ovsOp)["rows"].([]any) {
			result = append(result, row.(ovsOp))
		}
		return result
	}
	if len(readRows("Port", "_uuid")) != 3 || len(readRows("Interface", "_uuid")) != 3 {
		t.Fatal("incorrect port count")
	}
	found := false
	for _, r := range readRows("Port", "_uuid", "name", "tag", "vlan_mode", "interfaces", "external_ids") {
		if r["_uuid"].([]any)[1] == rows.Port {
			found = r["name"] == i.name() && r["vlan_mode"] == "access" && r["tag"] == float64(88) && r["interfaces"].([]any)[1] == rows.Intf
		}
	}
	if !found {
		t.Fatal("access attachment disagrees")
	}
	current := func() removalPin {
		versions := map[string]string{}
		for _, table := range []string{"Open_vSwitch", "Bridge", "Port", "Interface"} {
			for _, r := range readRows(table, "_uuid", "_version") {
				versions[r["_uuid"].([]any)[1].(string)] = r["_version"].([]any)[1].(string)
			}
		}
		s := switchState{Sequence: 42}
		for j, u := range p.ids() {
			s.Versions[j] = versions[u]
		}
		return removalPin{rows, s, versions[rows.Port], versions[rows.Intf]}
	}
	rollback := func() portTransaction {
		t.Helper()
		x, e := i.rollback(current())
		check(t, e)
		return x
	}
	// A committed insert alone does not prove that ovs-vswitchd has
	// acknowledged the change or observed the expected kernel veth.
	refused(rollback())
	// Simulate the system daemon's acknowledgement and interface observations.
	transact(engineUpdate("Open_vSwitch", p.DatabaseUUID, ovsOp{"cur_cfg": 42}),
		engineUpdate("Interface", rows.Intf, ovsOp{"ifindex": i.HostIndex, "mac_in_use": i.HostMAC, "mtu": p.MTU}))
	// Refuse a stale rollback and a fresh one if a third party changed ownership.
	staleremove := rollback()
	transact(engineUpdate("Port", rows.Port, ovsOp{"external_ids": []any{"map", []any{}}}))
	refused(staleremove)
	refused(rollback())
	transact(engineUpdate("Port", rows.Port, ovsOp{"external_ids": i.labels()}))
	for _, wrong := range []ovsOp{{"ifindex": 9999}, {"mac_in_use": "02:08:08:08:08:08"}, {"mtu": 1280}} {
		transact(engineUpdate("Interface", rows.Intf, wrong))
		refused(rollback())
		transact(engineUpdate("Interface", rows.Intf, ovsOp{"ifindex": i.HostIndex, "mac_in_use": i.HostMAC, "mtu": p.MTU}))
	}
	// A mirror on a different bridge is a weak reference. OVS would
	// silently prune it on deletion without the explicit exclusion.
	transact(engineInsert("Mirror", "watch", ovsOp{"name": "mirror_lab", "output_port": uuidAtom(rows.Port)}),
		engineInsert("Bridge", "other", ovsOp{"name": "other_lab", "mirrors": engineNamed("watch")}),
		engineUpdate("Open_vSwitch", p.DatabaseUUID, ovsOp{"bridges": []any{"set", []any{uuidAtom(p.BridgeUUID), engineNamed("other")}}}))
	refused(rollback())
	if len(readRows("Mirror", "output_port")) != 1 {
		t.Fatal("weak reference was disturbed")
	}
	transact(engineUpdate("Open_vSwitch", p.DatabaseUUID, ovsOp{"bridges": uuidAtom(p.BridgeUUID)}))
	if len(readRows("Port", "_uuid")) != 3 || len(readRows("Interface", "_uuid")) != 3 {
		t.Fatal("failed rollback modified state")
	}
	d := rollback()
	raw = call(d.request)
	if _, e := d.result(raw); e != nil {
		t.Fatalf("rollback failed: %v %s", e, raw)
	}
	refused(d)
	if len(readRows("Port", "_uuid")) != 2 || len(readRows("Interface", "_uuid")) != 2 {
		t.Fatal("rollback left residual rows")
	}
	transact(engineUpdate("Open_vSwitch", p.DatabaseUUID, ovsOp{"cur_cfg": 43}))
	if read().Sequence != 43 {
		t.Fatal("unexpected final configuration")
	}
}
