//go:build linux && ovsfixture

package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// The fixture alone sets up and changes the RAM database. Capture gets a
// different stream accepting SELECT only. UUIDs, versions and replies come
// from upstream OVS; endpoint, daemon acknowledgements and links are fake.
func TestOVSDBSupervisorCapture(t *testing.T) {
	for _, fault := range []string{"complete", "delayed", "no-ack", "stale-cas", "missing-final-ack"} {
		t.Run(fault, func(t *testing.T) {
			db, transact, p := engineLab(t)
			ctx := t.Context()
			baseline, err := engineWire(t, db).preflight(ctx, p)
			check(t, err)
			i := testPortIntent(t, p, baseline.State)
			target := labTarget(i)
			target.Link.Switch = baseline.Endpoint
			target.Link.HostNS, target.Link.PeerLinkNS = baseline.Endpoint.NetNS, baseline.Endpoint.NetNS
			var transcript []OVSRead
			var rows ownedRows
			delayed := fault == "delayed"
			sizes := []int{7, 7, 9, 9}
			if delayed {
				sizes = append(sizes, 9, 9)
			}
			guards := 0
			guard := func(context.Context) bool { guards++; return true }
			reader := engineWire(t, func(wire []byte) []byte {
				var q struct {
					Method, ID string
					Params     []json.RawMessage
				}
				check(t, json.Unmarshal(wire, &q))
				n := len(transcript)
				if n >= len(sizes) || q.Method != "transact" || len(q.Params) != sizes[n] || string(q.Params[0]) != `"Open_vSwitch"` {
					t.Fatal("unexpected request")
				}
				for _, op := range q.Params[1:] {
					var s readSelection
					check(t, json.Unmarshal(op, &s))
					if s.Op != "select" || len(s.Where) == 0 || len(s.Columns) == 0 {
						t.Fatal("non-select or unbounded operation on capture channel")
					}
				}
				for _, prior := range transcript {
					if q.ID == prior.ID {
						t.Fatal("reused SELECT nonce")
					}
				}
				raw := db(wire)
				if delayed {
					// Status changes only after the SELECT has already
					// sampled the committed but unacknowledged version.
					switch n {
					case 2:
						transact(engineUpdate("Open_vSwitch", p.DatabaseUUID, ovsOp{"cur_cfg": i.Before.Sequence + 1}),
							engineUpdate("Interface", rows.Intf, ovsOp{"ifindex": i.HostIndex, "mac_in_use": i.HostMAC, "mtu": p.MTU}))
					case 4:
						transact(engineUpdate("Open_vSwitch", p.DatabaseUUID, ovsOp{"cur_cfg": i.Before.Sequence + 2}))
					}
				}
				transcript = append(transcript, OVSRead{q.ID, fmt.Sprintf("%x", sha256.Sum256(wire)), bytes.Clone(raw)})
				return raw
			})
			epoch := [32]byte{41}
			c, err := reader.captureSupervisor(ctx, target, epoch)
			check(t, err)
			if c.before != baseline {
				t.Fatal("independent preflight disagrees")
			}
			read := cycleReader(c.read)
			_, err = read.observe(ctx, i, cutBefore, ownedRows{})
			check(t, err)
			hold, err := sealActivation(i)
			check(t, err)
			watch := rollbackWatch{rollbackPlan{hold, target.Link, epoch, [32]byte{7}, time.Now().Add(14 * time.Second).UTC()}, [32]byte{9}}
			check(t, c.bind(ctx, watch))

			attach, err := i.attach()
			check(t, err)
			insert := db(attach.request)
			rows, err = attach.result(insert)
			check(t, err)
			bound := guardedRows{watch, rows, sha256.Sum256(insert)}
			if fault != "no-ack" && !delayed {
				transact(engineUpdate("Open_vSwitch", p.DatabaseUUID, ovsOp{"cur_cfg": i.Before.Sequence + 1}),
					engineUpdate("Interface", rows.Intf, ovsOp{"ifindex": i.HostIndex, "mac_in_use": i.HostMAC, "mtu": p.MTU}))
			}
			var after removalPin
			if delayed {
				after, err = read.observeReady(ctx, i, cutInserted, rows, guard)
			} else {
				after, err = read.observe(ctx, i, cutInserted, rows)
			}
			if fault == "no-ack" {
				if err == nil || len(transcript) != 3 || c.stage != captureSpent {
					t.Fatal("unacknowledged insert")
				}
				return
			}
			check(t, err)
			undo, err := i.rollback(after)
			check(t, err)
			order := switchOrder{watch, after, bound.ReplySHA256, withdrawalFence(bound, sha256.Sum256(undo.request))}
			if fault == "stale-cas" {
				// Even a visible value changed back to its original has a new version.
				transact(engineUpdate("Port", rows.Port, ovsOp{"tag": 89}))
				transact(engineUpdate("Port", rows.Port, ovsOp{"tag": 88}))
			}
			reply := db(undo.request)
			err = c.withdrawn(order, reply)
			if fault == "stale-cas" {
				if !bytes.Contains(reply, []byte("timed out")) || err != ErrPending || len(transcript) != 3 {
					t.Fatal("accepted failed rollback")
				}
				return
			}
			check(t, err)
			if fault != "missing-final-ack" && !delayed {
				transact(engineUpdate("Open_vSwitch", p.DatabaseUUID, ovsOp{"cur_cfg": i.Before.Sequence + 2}))
			}
			var restored removalPin
			if delayed {
				restored, err = read.observeReady(ctx, i, cutRemoved, rows, guard)
			} else {
				restored, err = read.observe(ctx, i, cutRemoved, rows)
			}
			if fault == "missing-final-ack" {
				if err == nil || len(transcript) != 4 || c.stage != captureSpent {
					t.Fatal("unacknowledged withdrawal")
				}
				return
			}
			check(t, err)
			r, err := c.finish(operatorEvidence{Ordinary: isolatedRemovalDigest(bound, after, restored)})
			check(t, err)
			if delayed {
				if len(transcript) != 6 || guards != 2 || !reflect.DeepEqual(c.waitIDs, []string{transcript[2].ID, transcript[4].ID}) {
					t.Fatal("unexpected reload transcript")
				}
				// Exactly three final reads; no intermediate sample and no
				// re-encoding of the final query or original reply frame.
				transcript = []OVSRead{transcript[0], transcript[1], transcript[3], transcript[5]}
			}
			if !reflect.DeepEqual(transcript, append([]OVSRead{r.Preflight}, r.Reads[:]...)) ||
				r.Bound != bound || !bytes.Equal(r.UndoReply, reply) || r.UndoSHA256 != fmt.Sprintf("%x", sha256.Sum256(undo.request)) {
				t.Fatal("capture differs from upstream transaction transcript")
			}
		})
	}
}
