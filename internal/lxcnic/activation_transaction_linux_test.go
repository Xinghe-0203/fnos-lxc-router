package lxcnic

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func testPortIntent(t *testing.T, pin AccessPin, before switchState) portIntent {
	t.Helper()
	r := request()
	n, err := r.network()
	check(t, err)
	staged := record{Staged, approvalTarget{
		Schema: schema, Request: r, Identity: [32]byte{1}, Revision: 4, Anchor: pin.anchor(),
		UCI: lanDigest(n), Veth: r.stanza(), Nonce: [16]byte{11},
	}}
	return portIntent{Saved: staged, Approved: staged.receipt(), Pin: pin, Before: before,
		Attempt: [16]byte{5, 4, 3, 2, 1, 9}, HostIndex: 28, HostMAC: "02:01:03:05:07:09"}
}

func labIntent(t *testing.T) portIntent {
	t.Helper()
	s, err := verifySwitch(frame(labDB()), testID, labPin())
	check(t, err)
	return testPortIntent(t, labPin(), s)
}

func labRemoval(t *testing.T, i portIntent) removalPin {
	t.Helper()
	a, err := i.attach()
	check(t, err)
	rows, err := a.result(frame(txReply(a)))
	check(t, err)
	s := i.Before
	s.Sequence++
	s.Versions[0], s.Versions[1] = rowID(111), rowID(112)
	return removalPin{rows, s, rowID(113), rowID(114)}
}

func txReply(tx portTransaction) ovsOp {
	var results []any
	n := 200
	for _, verb := range tx.verbs {
		item := ovsOp{}
		switch verb {
		case "mutate", "delete":
			item["count"] = 1
		case "insert":
			n++
			item["uuid"] = uuidAtom(rowID(n))
		}
		results = append(results, item)
	}
	return ovsOp{"id": tx.id, "result": results, "error": nil}
}

func inspectTx(t *testing.T, tx portTransaction) []ovsOp {
	t.Helper()
	var body struct {
		ID, Method string
		Params     []json.RawMessage
	}
	check(t, json.Unmarshal(tx.request, &body))
	if body.ID != tx.id || body.Method != "transact" || string(body.Params[0]) != "\"Open_vSwitch\"" || len(body.Params) != len(tx.verbs)+1 {
		t.Fatal("RPC envelope")
	}
	ops := []ovsOp{}
	for j, raw := range body.Params[1:] {
		op, err := strictActivationObject(raw)
		check(t, err)
		if op["op"] != tx.verbs[j] {
			t.Fatal("wrong result shape")
		}
		if op["op"] == "wait" {
			if op["timeout"] != json.Number("0") || op["until"] != "==" || op["rows"] == nil {
				t.Fatal("wait or missing rows")
			}
			if j < 6 {
				expected := op["rows"].([]any)[0].(ovsOp)
				if op["table"] != accessTable(j) || !reflect.DeepEqual(expected["_uuid"], uuidAtom(tx.intent.Pin.ids()[j])) || expected["_version"] == nil {
					t.Fatal("unscoped CAS")
				}
			}
		}
		ops = append(ops, op)
	}
	if last := ops[len(ops)-1]; last["op"] != "commit" || last["durable"] != true {
		t.Fatal("not durable")
	}
	return ops
}

func TestPortTransactionOwnershipAndAtomicVLAN(t *testing.T) {
	i := labIntent(t)
	tx, err := i.attach()
	check(t, err)
	again, err := i.attach()
	check(t, err)
	if !bytes.Equal(tx.request, again.request) || !validID(tx.id) {
		t.Fatal("non-deterministic")
	}
	for _, private := range []string{i.Approved.ID, i.Saved.Profile.Request.Address, i.Saved.Profile.Request.Gateway, "/run/", "/etc/", "lxc.net."} {
		if bytes.Contains(tx.request, []byte(private)) {
			t.Fatal("leaked private data")
		}
	}
	ops := inspectTx(t, tx)
	if len(ops) != 23 || !slices.Equal(tx.verbs[16:], []string{"insert", "insert", "mutate", "mutate", "wait", "wait", "commit"}) {
		t.Fatal("unexpected transaction order")
	}
	for _, op := range ops[6:16] {
		if op["op"] != "wait" || len(op["rows"].([]any)) != 0 {
			t.Fatal("missing collision guard")
		}
	}
	nic, port := ops[16]["row"].(ovsOp), ops[17]["row"].(ovsOp)
	if nic["name"] != i.name() || nic["type"] != "system" || port["name"] != i.name() || port["tag"] != json.Number("88") || port["vlan_mode"] != "access" ||
		!reflect.DeepEqual(port["trunks"], emptySet()) || !reflect.DeepEqual(port["cvlans"], emptySet()) ||
		!reflect.DeepEqual(port["interfaces"], []any{"named-uuid", ops[16]["uuid-name"]}) ||
		!reflect.DeepEqual(port["external_ids"], i.labels()) || !reflect.DeepEqual(nic["external_ids"], i.labels()) {
		t.Fatal("missing ownership/access")
	}
	if !reflect.DeepEqual(ops[18]["mutations"], []any{[]any{"ports", "insert", []any{"named-uuid", ops[17]["uuid-name"]}}}) {
		t.Fatal("replaced bridge or linked wrong port")
	}
	r := labRemoval(t, i)
	if r.Rows.Intf != rowID(201) || r.Rows.Port != rowID(202) {
		t.Fatal("insert IDs reversed")
	}
	detach, err := i.rollback(r)
	check(t, err)
	ops = inspectTx(t, detach)
	if len(ops) != 24 || !slices.Equal(detach.verbs[17:], []string{"mutate", "delete", "delete", "mutate", "wait", "wait", "commit"}) {
		t.Fatal("unexpected rollback order")
	}
	for j, id := range []string{r.Rows.Port, r.Rows.Intf} {
		expected := ops[6+j]["rows"].([]any)[0].(ovsOp)
		if !reflect.DeepEqual(expected["_uuid"], uuidAtom(id)) || !reflect.DeepEqual(expected["external_ids"], i.labels()) ||
			!reflect.DeepEqual(ops[18+j]["where"], match("_uuid", uuidAtom(id))) {
			t.Fatal("unowned deletion")
		}
	}
	if !reflect.DeepEqual(ops[17]["mutations"], []any{[]any{"ports", "delete", uuidAtom(r.Rows.Port)}}) {
		t.Fatal("unsafe detach")
	}
	out, err := detach.result(frame(txReply(detach)))
	check(t, err)
	if out != (ownedRows{}) {
		t.Fatal("rollback issued a fresh attachment receipt")
	}
}

func TestRejectInvalidPortBindings(t *testing.T) {
	base := labIntent(t)
	for _, edit := range []func(*portIntent){
		func(i *portIntent) { i.Saved.Phase = Withdrawn; i.Approved = i.Saved.receipt() },
		func(i *portIntent) { i.Saved.Profile.Identity[0]++ },
		func(i *portIntent) { i.Approved.Revision += 2 },
		func(i *portIntent) { i.Pin.Uplink.AccessVLAN++ },
		func(i *portIntent) { i.Pin.BridgeUUID = rowID(69) },
		func(i *portIntent) { i.Before.Sequence = math.MaxInt64 - 1 },
		func(i *portIntent) { i.Before.Sequence = -1 },
		func(i *portIntent) { i.Before.Versions[2] = "" }, func(i *portIntent) { i.Before.Versions[1] = i.Before.Versions[0] },
		func(i *portIntent) { i.Attempt = [16]byte{} }, func(i *portIntent) { i.Attempt = i.Saved.Profile.Nonce },
		func(i *portIntent) { i.HostIndex = i.Pin.Local.IfIndex }, func(i *portIntent) { i.HostIndex = 0 },
		func(i *portIntent) { i.HostMAC = i.Saved.Profile.Request.MAC },
		func(i *portIntent) { i.HostMAC = i.Pin.Uplink.MAC }, func(i *portIntent) { i.HostMAC = "03:01:02:03:04:05" },
		func(i *portIntent) { i.Pin.Uplink.Name = i.name() },
	} {
		i := base
		edit(&i)
		if got, err := i.attach(); err != ErrActivationTopology || got.request != nil {
			t.Fatal("accepted detached or conflicting pin")
		}
	}
	r := labRemoval(t, base)
	for _, edit := range []func(*removalPin){
		func(r *removalPin) { r.Rows.Binding[1]++ },
		func(r *removalPin) { r.Rows.Port = rowID(989) }, func(r *removalPin) { r.Rows.Intf = r.Rows.Port },
		func(r *removalPin) { r.Current.Sequence++ }, func(r *removalPin) { r.Current.Versions[1] = base.Before.Versions[1] },
		func(r *removalPin) { r.IntfVersion = r.PortVersion }, func(r *removalPin) { r.IntfVersion = "" },
	} {
		other := r
		edit(&other)
		if got, err := base.rollback(other); err != ErrActivationTopology || got.request != nil {
			t.Fatal("accepted mismatched removal")
		}
	}
	next := base
	next.Attempt[12]++
	if got, err := next.rollback(r); err != ErrActivationTopology || got.request != nil {
		t.Fatal("cross-attempt replay")
	}
}

func TestRejectIncompleteOrContradictoryResults(t *testing.T) {
	i := labIntent(t)
	a, err := i.attach()
	check(t, err)
	d, err := i.rollback(labRemoval(t, i))
	check(t, err)
	for _, tx := range []portTransaction{a, d} {
		reject := func(raw []byte) {
			t.Helper()
			got, err := tx.result(raw)
			if err != ErrPending || got != (ownedRows{}) {
				t.Fatal("accepted ambiguous transaction")
			}
		}
		original := frame(txReply(tx))
		reject(append(original, '{', '}'))
		reject([]byte(strings.Repeat(" ", maxActivationReply) + string(original)))
		reject(bytes.Replace(original, []byte(`"error":null`), []byte(`"error":null,"error":null`), 1))
		reject(bytes.Replace(original, []byte(`"count":1`), []byte(`"count":1,"count":1`), 1))
		reject(bytes.Replace(original, []byte(tx.id), []byte(testID), 1))
		obj := txReply(tx)
		obj["result"] = append(obj["result"].([]any), ovsOp{"error": "constraint violation"})
		reject(frame(obj))
		obj = txReply(tx)
		obj["error"] = "private failure"
		reject(frame(obj))
		obj = txReply(tx)
		obj["result"] = obj["result"].([]any)[:len(tx.verbs)-1]
		reject(frame(obj))
		for j, verb := range tx.verbs {
			for _, wrong := range []any{nil, ovsOp{"error": "timed out"}, ovsOp{"count": 0}, ovsOp{"count": 2}, ovsOp{"count": "1"}, ovsOp{"uuid": uuidAtom(i.Pin.Uplink.PortUUID)}} {
				obj = txReply(tx)
				obj["result"].([]any)[j] = wrong
				reject(frame(obj))
			}
			if verb == "insert" {
				obj = txReply(tx)
				obj["result"].([]any)[j] = ovsOp{"uuid": []any{"named-uuid", "router_port"}}
				reject(frame(obj))
			}
		}
	}
	obj := txReply(a)
	obj["result"].([]any)[17] = obj["result"].([]any)[16]
	if r, err := a.result(frame(obj)); err != ErrPending || r != (ownedRows{}) {
		t.Fatal("duplicate insert UUID")
	}
}
