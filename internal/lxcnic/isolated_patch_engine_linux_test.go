//go:build linux && ovsfixture

package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Uses upstream OVS's actual in-memory engine and schema. No socket,
// daemon, network or host interface is involved. The transitions of
// cur_cfg and ofport are explicitly simulated rather than claimed.
func patchEngine(t *testing.T) (patchCut, func([]byte) []byte, func(...ovsOp) []any) {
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
		results, ok := obj["result"].([]any)
		if !ok || len(results) != len(ops) {
			t.Fatalf("commit failed: %s", raw)
		}
		for _, v := range results {
			if v == nil || v.(ovsOp)["error"] != nil {
				t.Fatalf("setup failed: %s", raw)
			}
		}
		return results
	}
	enroll := patchEnrollment{Schema: patchSchema, Boot: rowID(11), Sequence: 41}
	var ops []ovsOp
	for i, name := range []string{"fnr-lab-a", "fnr-lab-b"} {
		mac := []string{"02:11:22:33:44:55", "02:11:22:33:44:66"}[i]
		enroll.Local[i] = patchLocal{Index: i + 3, MAC: mac}
		n := []string{"a", "b"}[i]
		ops = append(ops, engineInsert("Interface", "iface"+n, ovsOp{"name": name, "type": "internal", "mac_in_use": mac, "ifindex": i + 3, "ofport": 65534}),
			engineInsert("Port", "port"+n, ovsOp{"name": name, "interfaces": engineNamed("iface" + n)}),
			engineInsert("Bridge", "br"+n, ovsOp{"name": name, "ports": engineNamed("port" + n), "fail_mode": "secure", "datapath_type": "system",
				"external_ids": []any{"map", []any{[]any{"fnos-lxc-purpose", "isolated-patch-v1"}}}, "other_config": []any{"map", []any{[]any{"hwaddr", mac}}}}))
	}
	ops = append(ops, engineInsert("Open_vSwitch", "db", ovsOp{"bridges": []any{"set", []any{engineNamed("bra"), engineNamed("brb")}}, "cur_cfg": 41, "next_cfg": 41}))
	created := transact(ops...)
	uid := func(n int) string { return created[n].(ovsOp)["uuid"].([]any)[1].(string) }
	enroll.Database = uid(6)
	for i := range enroll.Local {
		enroll.Local[i].Bridge = uid(i*3 + 2)
		enroll.Local[i].Port = uid(i*3 + 1)
		enroll.Local[i].Interface = uid(i * 3)
	}
	return patchCut{Enrollment: enroll, Nonce: [16]byte{1, 2, 3}}, call, transact
}

func TestIsolatedPatchEngine(t *testing.T) {
	for _, mode := range []string{"success", "external-port", "changed-peer", "stale-version", "switchd-error", "foreign-qos", "foreign-bfd"} {
		t.Run(mode, func(t *testing.T) {
			before, call, change := patchEngine(t)
			read := func(p patchCut) patchState {
				t.Helper()
				q, err := p.selectCut(testID)
				check(t, err)
				raw := call(q)
				s, err := p.observed(testID, raw)
				if err != nil {
					t.Fatalf("read: %v %s", err, raw)
				}
				return s
			}
			refuse := func(tx portTransaction) {
				t.Helper()
				raw := call(tx.request)
				if !bytes.Contains(raw, []byte("timed out")) {
					t.Fatalf("no CAS refusal: %s", raw)
				}
				if _, err := tx.mutationIDs(raw); err == nil {
					t.Fatal("negative ACK accepted")
				}
			}
			state := read(before)
			if !state.Applied {
				t.Fatal("unsettled fixture")
			}
			tx, err := before.mutation(state)
			check(t, err)
			a := before.Enrollment.Local[0]
			if mode == "external-port" {
				change(engineInsert("Interface", "uplink", ovsOp{"name": "outside", "type": "system"}),
					engineInsert("Port", "other", ovsOp{"name": "outside", "interfaces": engineNamed("uplink")}),
					ovsOp{"op": "mutate", "table": "Bridge", "where": match("_uuid", uuidAtom(a.Bridge)), "mutations": []any{[]any{"ports", "insert", engineNamed("other")}}})
				refuse(tx)
				q, e := before.selectCut(testID)
				check(t, e)
				if _, e = before.observed(testID, call(q)); e == nil {
					t.Fatal("accepted extra uplink")
				}
				return
			}
			if mode == "stale-version" {
				change(engineUpdate("Bridge", a.Bridge, ovsOp{"fail_mode": "standalone"}))
				change(engineUpdate("Bridge", a.Bridge, ovsOp{"fail_mode": "secure"}))
				refuse(tx)
				return
			}
			attached, e := before.advance(state, call(tx.request))
			check(t, e)
			refuse(tx)
			if read(attached).Applied {
				t.Fatal("lagging switchd accepted")
			}
			change(engineUpdate("Open_vSwitch", before.Enrollment.Database, ovsOp{"cur_cfg": 42}),
				engineUpdate("Interface", attached.Added[0], ovsOp{"ofport": 1}),
				engineUpdate("Interface", attached.Added[2], ovsOp{"ofport": 1}))
			if mode == "switchd-error" {
				change(engineUpdate("Interface", attached.Added[0], ovsOp{"error": "fixture failure", "ofport": -1}))
			}
			state = read(attached)
			if state.Applied != (mode != "switchd-error") {
				t.Fatal("misclassified port status")
			}
			tx, e = attached.mutation(state)
			check(t, e)
			if mode == "changed-peer" || mode == "foreign-qos" || mode == "foreign-bfd" {
				switch mode {
				case "changed-peer":
					change(engineUpdate("Interface", attached.Added[0], ovsOp{"options": patchMap("peer", "other")}))
				case "foreign-qos":
					change(engineInsert("QoS", "foreign", ovsOp{"type": "linux-htb"}), engineUpdate("Port", attached.Added[1], ovsOp{"qos": engineNamed("foreign")}))
				case "foreign-bfd":
					change(engineUpdate("Interface", attached.Added[0], ovsOp{"bfd": patchMap("enable", "true")}))
				}
				refuse(tx)
				q, e := attached.selectCut(testID)
				check(t, e)
				if _, e = attached.observed(testID, call(q)); e == nil {
					t.Fatal("accepted foreign peer")
				}
				return
			}
			restored, e := attached.advance(state, call(tx.request))
			check(t, e)
			refuse(tx)
			if read(restored).Applied {
				t.Fatal("claimed early withdrawal")
			}
			change(engineUpdate("Open_vSwitch", before.Enrollment.Database, ovsOp{"cur_cfg": 43}))
			if !read(restored).Applied {
				t.Fatal("missing withdrawal")
			}
			if _, e = restored.mutation(read(restored)); e == nil {
				t.Fatal("third write")
			}
		})
	}
}

// Exercise the actual durable fence and independent observer over split
// JSON frames. Kernel/console probes and the two switchd acks are
// synthetic; no root action or live OVS daemon is run.
func TestIsolatedPatchSupervisor(t *testing.T) {
	for _, mode := range []string{"ordinary", "controller-loss", "bad-insert-receipt", "preexisting-fence", "lost-withdrawal", "changed-receipt"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			before, call, change := patchEngine(t)
			dir := filepath.Join(t.TempDir(), "isolated")
			check(t, os.Mkdir(dir, 0700))
			d, err := (storage{dir: dir, owner: uint32(os.Geteuid())}).lockDirectory()
			check(t, err)
			defer d.close()
			admit := func(context.Context) bool { return true }
			insert := patchChannel{engineWire(t, call), admit}
			state, peer, err := insert.read(ctx, before, sampleEndpoint())
			check(t, err)
			r := patchRound{Anchor: patchAnchor{Enrollment: before.Enrollment, Endpoint: peer}, Before: state, Nonce: before.Nonce, Parent: 13, Child: 15, Until: time.Now().UTC().Add(12 * time.Second)}
			if !r.valid() {
				t.Fatal("invalid fixture")
			}
			check(t, patchSave(ctx, d, "intent.v1", r))
			tx, err := before.mutation(state)
			check(t, err)
			hash := sha256.Sum256(tx.request)
			check(t, patchSave(ctx, d, "insert-attempt.v1", hash))
			if patchSave(ctx, d, "insert-attempt.v1", hash) == nil {
				t.Fatal("attempt overwritten")
			}
			raw, _, err := insert.exchange(ctx, before, peer, "", &state)
			check(t, err)
			inserted, err := before.advance(state, raw)
			check(t, err)
			change(engineUpdate("Open_vSwitch", before.Enrollment.Database, ovsOp{"cur_cfg": 42}),
				engineUpdate("Interface", inserted.Added[0], ovsOp{"ofport": 1}),
				engineUpdate("Interface", inserted.Added[2], ovsOp{"ofport": 1}))
			if mode == "bad-insert-receipt" {
				raw = []byte("{}")
			}
			check(t, d.nativeWrite(ctx, "insert-receipt.v1", raw, maxActivationReply))
			if mode == "preexisting-fence" {
				check(t, patchSave(ctx, d, "withdraw-attempt.v1", hash))
			}
			removed := 0
			replaced := false
			supervisor := patchChannel{engineWire(t, func(b []byte) []byte {
				reply := call(b)
				if bytes.Contains(b, []byte(`"op":"delete"`)) {
					removed++
					if mode == "lost-withdrawal" {
						return []byte("{}")
					}
					change(engineUpdate("Open_vSwitch", before.Enrollment.Database, ovsOp{"cur_cfg": 43}))
				} else if mode == "changed-receipt" && !replaced {
					check(t, os.Rename(filepath.Join(dir, "insert-receipt.v1"), filepath.Join(dir, "original")))
					check(t, d.nativeWrite(ctx, "insert-receipt.v1", raw, maxActivationReply))
					replaced = true
				}
				return reply
			}), admit}
			err = r.withdraw(ctx, d, supervisor, mode != "controller-loss")
			want := ErrPending
			switch mode {
			case "ordinary":
				want = nil
			case "controller-loss":
				want = ErrPatchRemoved
			}
			if !errors.Is(err, want) {
				t.Fatalf("outcome %v, expected %v", err, want)
			}
			if (removed == 1) != (mode == "ordinary" || mode == "controller-loss" || mode == "lost-withdrawal") || removed > 1 {
				t.Fatalf("withdraw count %d", removed)
			}
			if _, _, err := d.nativeRead("readback.v1", operatorFrameLimit); (err == nil) != (mode == "ordinary" || mode == "controller-loss") {
				t.Fatal("readback status")
			}
			n := removed
			if r.withdraw(ctx, d, supervisor, true) == nil || removed != n {
				t.Fatal("withdrawal replay")
			}
		})
	}
}
