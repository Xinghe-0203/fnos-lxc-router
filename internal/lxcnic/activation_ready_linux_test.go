package lxcnic

import (
	"context"
	"net"
	"testing"
	"time"
)

// Synthetic OVSDB stream: snapshotBytes independently enforces a new
// challenge, the exact SELECT-only columns and the original ownership.
func (f *cycleLab) delayedSnapshot(wire []byte, empty bool) ovsOp {
	f.t.Helper()
	db, err := strictActivationObject(f.snapshotBytes(wire))
	check(f.t, err)
	row(db, 0)["cur_cfg"] = 41 + int(f.stage) - 1
	row(db, 0)["_version"] = uuidAtom(rowID(501))
	if empty {
		iface := row(db, 7)
		iface["_version"] = uuidAtom(rowID(502))
		iface["ifindex"], iface["mac_in_use"], iface["mtu"] = emptySet(), emptySet(), emptySet()
	}
	return db
}

func TestReloadCoordinator(t *testing.T) {
	for _, fault := range []string{"delayed", "revoked", "already-confirmed-removal"} {
		t.Run(fault, func(t *testing.T) {
			f := newCycleLab(t)
			i := f.target.Intent
			seen := [3]int{}
			original := f.c.witness
			f.c.witness = func(ctx context.Context, nonce [32]byte) (cycleWitness, error) {
				if fault == "revoked" && seen[cutInserted] > 0 {
					return cycleWitness{}, ErrReview
				}
				return original(ctx, nonce)
			}
			open := switchDial(func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
				return &selectStream{t: t, respond: func(wire []byte) []byte {
					seen[f.stage]++
					if f.stage == cutInserted && seen[f.stage] == 1 {
						return frame(f.delayedSnapshot(wire, true))
					}
					if f.stage == cutRemoved && fault == "already-confirmed-removal" {
						return frame(f.delayedSnapshot(wire, false))
					}
					return f.snapshotBytes(wire)
				}}, func() (switchEndpoint, error) { return f.observation().Endpoint, nil }, nil
			})
			f.c.read = open.observer(f.observation(), i)
			proof, err := f.c.run(t.Context(), f.s, f.target)
			if err != ErrPending || (proof != [32]byte{}) != (fault == "delayed") || f.before != 1 {
				t.Fatal("unexpected acceptance", err, f.before, f.after, seen)
			}
			if fault == "revoked" {
				if seen != [3]int{2, 1, 0} || f.after != 0 {
					t.Fatal("continued after authorization was lost")
				}
			} else if seen != [3]int{2, 2, 1} || f.after != 1 {
				t.Fatal("replayed a mutation or waited out a regression", seen)
			}
		})
	}
}

func TestReloadRejectsAmbiguity(t *testing.T) {
	for _, fault := range []string{"partial", "zero", "mac", "error", "extra", "skipped", "stale", "member", "tag", "label", "wrong-id", "stale-id", "version", "port-aba", "bridge-aba", "interface-aba", "index-regressed", "missing-confirmed", "old-interface-version", "recycled", "peer", "no-guard", "single-read"} {
		t.Run(fault, func(t *testing.T) {
			f := newCycleLab(t)
			f.stage = cutInserted
			i := f.target.Intent
			rows := labRemoval(t, i).Rows
			dials, writes, checks := 0, 0, 0
			var prior string
			second := fault == "version" || fault == "port-aba" || fault == "bridge-aba" || fault == "interface-aba" || fault == "index-regressed" || fault == "old-interface-version" || fault == "recycled" || fault == "stale-id" || fault == "peer"
			open := switchDial(func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
				dials++
				if dials > 2 {
					t.Fatal("requeried ambiguous observation")
				}
				peer := f.observation().Endpoint
				if fault == "peer" && dials == 2 {
					peer.Start++
				}
				return &selectStream{t: t, respond: func(wire []byte) []byte {
					writes++
					if dials == 2 {
						var db ovsOp
						if fault == "index-regressed" {
							db = f.delayedSnapshot(wire, true)
						} else {
							var err error
							db, err = strictActivationObject(f.snapshotBytes(wire))
							check(t, err)
						}
						switch fault {
						case "stale-id":
							db["id"] = prior
						case "version":
							row(db, 0)["_version"] = uuidAtom(rowID(501))
						case "bridge-aba":
							row(db, 1)["_version"] = uuidAtom(rowID(507))
						case "port-aba":
							row(db, 6)["_version"] = uuidAtom(rowID(507))
						case "interface-aba":
							row(db, 7)["_version"] = uuidAtom(rowID(507))
						case "old-interface-version":
							row(db, 7)["_version"] = uuidAtom(rowID(502))
						case "recycled":
							row(db, 0)["_version"] = uuidAtom(rowID(502))
						default:
							if fault != "index-regressed" {
								t.Fatal("unexpected read", fault)
							}
						}
						return frame(db)
					}
					db := f.delayedSnapshot(wire, fault != "index-regressed" && fault != "interface-aba")
					prior = db["id"].(string)
					switch fault {
					case "partial":
						row(db, 7)["ifindex"] = i.HostIndex
					case "zero":
						row(db, 7)["ifindex"] = 0
					case "mac":
						row(db, 7)["mac_in_use"] = i.Pin.Local.MAC
					case "error":
						row(db, 7)["error"] = "not created"
					case "extra":
						row(db, 7)["extra"] = true
					case "skipped":
						row(db, 0)["next_cfg"] = 43
					case "stale":
						row(db, 0)["cur_cfg"] = 40
					case "member":
						row(db, 4)["_version"] = uuidAtom(rowID(509))
					case "tag":
						row(db, 6)["tag"] = 90
					case "label":
						row(db, 7)["external_ids"] = []any{"map", []any{}}
					case "wrong-id":
						db["id"] = "bad"
					case "missing-confirmed":
						row(db, 0)["cur_cfg"] = 42
					}
					return frame(db)
				}}, func() (switchEndpoint, error) { return peer, nil }, nil
			})
			read := open.observer(f.observation(), i)
			var got removalPin
			var err error
			if fault == "single-read" {
				got, err = read.observe(t.Context(), i, cutInserted, rows)
			} else {
				got, err = read.observeReady(t.Context(), i, cutInserted, rows, func(context.Context) bool {
					checks++
					return fault != "no-guard"
				})
			}
			wantDials, wantChecks := 1, 0
			if second {
				wantDials, wantChecks = 2, 1
			}
			if fault == "no-guard" {
				wantChecks = 1
			}
			wantWrites := wantDials
			if fault == "peer" {
				wantWrites--
			}
			if got != (removalPin{}) || err != ErrActivationTopology || dials != wantDials || checks != wantChecks || writes != wantWrites {
				t.Fatal("unsafe acceptance or replay", err, dials, writes, checks)
			}
		})
	}
}

func TestReloadDeadline(t *testing.T) {
	for _, fault := range []string{"expiry", "cancel", "guard-cancel", "before", "missing"} {
		t.Run(fault, func(t *testing.T) {
			f := newCycleLab(t)
			f.stage = cutRemoved
			i := f.target.Intent
			rows := labRemoval(t, i).Rows
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			deadline, _ := ctx.Deadline()
			dials := 0
			open := switchDial(func(call context.Context) (net.Conn, func() (switchEndpoint, error), error) {
				if until, ok := call.Deadline(); !ok || until.After(deadline) {
					t.Fatal("stretched read deadline")
				}
				dials++
				if dials > 1 {
					t.Fatal("retried a cancelled operation")
				}
				return &selectStream{t: t, respond: func(wire []byte) []byte {
					if fault == "cancel" {
						cancel()
					}
					return frame(f.delayedSnapshot(wire, false))
				}}, func() (switchEndpoint, error) { return f.observation().Endpoint, nil }, nil
			})
			read := open.observer(f.observation(), i)
			guard := func(call context.Context) bool {
				if until, ok := call.Deadline(); !ok || until.After(deadline) {
					t.Fatal("stretched witness deadline")
				}
				if fault == "guard-cancel" {
					cancel()
				} else if fault == "expiry" {
					<-call.Done()
				}
				return true
			}
			cut, want := cutRemoved, 1
			if fault == "before" {
				cut, want, rows = cutBefore, 0, ownedRows{}
			}
			if fault == "missing" {
				guard, want = nil, 0
			}
			if got, err := read.observeReady(ctx, i, cut, rows, guard); got != (removalPin{}) || err != ErrActivationTopology || dials != want {
				t.Fatal("late observation or invalid admission", err, dials)
			}
			if fault == "expiry" && ctx.Err() != context.DeadlineExceeded {
				t.Fatal("failed to honor original deadline")
			}
		})
	}
}
