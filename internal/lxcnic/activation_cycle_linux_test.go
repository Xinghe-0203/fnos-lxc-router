package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// This double never opens a socket, runs a command or inspects a real link.
// Only the exclusive directory lock and the synced journal use real storage.
type cycleLab struct {
	t             *testing.T
	s             storage
	target        cycleTarget
	c             isolatedCycle
	events        []string
	watch         rollbackWatch
	review        [32]byte
	before, after int
	owner         bool
	stage         cycleCut
	seen          map[string]bool
}

func newCycleLab(t *testing.T) *cycleLab {
	t.Helper()
	m, _, d, i := pendingFixture(t)
	d.close()
	return cycleLabAt(t, m.store, labTarget(i))
}

func labTarget(i portIntent) cycleTarget {
	k := cycleLink{Identity: i.Saved.Profile.Identity, UCI: i.Saved.Profile.UCI, Revision: i.Approved.Revision,
		HostNS: 310, PeerNS: 401, HostLinkNS: 401, PeerLinkNS: 310, HostKind: "veth", PeerKind: "veth", PeerName: "eth0",
		HostIndex: i.HostIndex, PeerIndex: 3, HostIfLink: 3, PeerIfLink: i.HostIndex,
		HostName: i.name(), HostMAC: i.HostMAC, PeerMAC: i.Saved.Profile.Request.MAC, MTU: i.Pin.MTU, Baseline: [32]byte{71}}
	k.Switch = sampleEndpoint()
	k.Switch.NetNS = k.HostNS
	return cycleTarget{i, k}
}

func cycleLabAt(t *testing.T, s storage, target cycleTarget) *cycleLab {
	t.Helper()
	i, k := target.Intent, target.Link
	f := &cycleLab{t: t, s: s, target: target, seen: make(map[string]bool)}
	epoch := [32]byte{41}
	seal, err := sealActivation(i)
	check(t, err)
	remove := labRemoval(t, i)
	attached, err := i.attach()
	check(t, err)
	removed, err := i.rollback(remove)
	check(t, err)
	event := func(step string) {
		t.Helper()
		if !f.owner {
			t.Fatal("owner not held at", step)
		}
		if locked, err := f.s.lock(); err != ErrBusy || locked != nil {
			t.Fatal("directory not held at", step)
		}
		f.events = append(f.events, step)
	}
	f.c.review = func(ctx context.Context, r cycleReview) (cycleConsent, error) {
		if r.Target != f.target || r.Challenge == [32]byte{} || f.owner || ctx.Err() != nil {
			t.Fatal("inexact review")
		}
		handle, err := f.s.lock()
		check(t, err)
		handle.close()
		f.events = append(f.events, "review")
		f.review = r.Challenge
		return cycleConsent{Consent{r.Challenge, true, true, true, true}, true}, nil
	}
	f.c.acquire = func(ctx context.Context, target cycleTarget) (cycleLease, error) {
		if f.owner || target != f.target || ctx.Err() != nil {
			t.Fatal("unexpected owner request")
		}
		f.owner = true
		event("lock")
		return cycleLease{epoch, func(closeCtx context.Context) error {
			if closeCtx.Err() != nil {
				t.Fatal("release inherited cancellation")
			}
			event("release")
			f.owner = false
			return nil
		}}, nil
	}
	f.c.witness = func(ctx context.Context, nonce [32]byte) (cycleWitness, error) {
		event("witness")
		if f.seen[string(nonce[:])] || nonce == [32]byte{} || ctx.Err() != nil {
			t.Fatal("stale witness")
		}
		f.seen[string(nonce[:])] = true
		return cycleWitness{epoch, nonce, f.watch.ID, k, true, true, true, true}, nil
	}
	f.c.read = func(ctx context.Context, q cycleSelection) ([]byte, error) {
		event("read" + strconv.Itoa(int(f.stage)))
		if ctx.Err() != nil {
			t.Fatal("cancelled query")
		}
		return f.snapshot(q), nil
	}
	f.c.recovery.arm = func(ctx context.Context, p rollbackPlan) (rollbackWatch, error) {
		event("arm")
		var h activationEnvelope
		b, err := os.ReadFile(filepath.Join(f.s.dir, activationPendingName))
		check(t, err)
		check(t, json.Unmarshal(b, &h))
		deadline, ok := ctx.Deadline()
		if h != seal || p.Hold != h || p.Link != k || p.Epoch != epoch || p.Approval != f.review || !ok ||
			!deadline.Before(p.Until) || time.Until(p.Until) > 15*time.Second || time.Until(p.Until) <= 0 {
			t.Fatal("watch not bound to durable intent, owner, authorization or deadline")
		}
		f.watch = rollbackWatch{p, [32]byte{99}}
		return f.watch, nil
	}
	f.c.attach = func(ctx context.Context, grant switchGrant) ([]byte, error) {
		event("attach")
		if grant.order != (switchOrder{watch: f.watch}) || ctx.Err() != nil || f.stage != cutBefore {
			t.Fatal("unexpected write")
		}
		f.stage = cutInserted
		f.before++
		return frame(txReply(attached)), nil
	}
	f.c.recovery.pin = func(ctx context.Context, b guardedRows, reply string) (guardedRows, error) {
		event("pin")
		if b.Watch != f.watch || b.Rows != remove.Rows || b.ReplySHA256 != sha256.Sum256([]byte(reply)) || ctx.Err() != nil || f.stage != cutInserted {
			t.Fatal("unverified insert receipt")
		}
		return b, nil
	}
	f.c.recovery.remove = func(ctx context.Context, b guardedRows, request withdrawalProposal) ([]byte, error) {
		event("remove")
		deadline, ok := ctx.Deadline()
		if b.Watch != f.watch || b.Rows != remove.Rows || request != (withdrawalProposal{remove, sha256.Sum256(removed.request)}) || f.stage != cutInserted ||
			ctx.Err() != nil || !ok || !deadline.Equal(b.Watch.Plan.Until) {
			t.Fatal("unguarded removal")
		}
		f.stage = cutRemoved
		f.after++
		return frame(txReply(removed)), nil
	}
	f.c.recovery.isolate = func(ctx context.Context, p rollbackPlan) error {
		event("isolate")
		if ctx.Err() != nil || p.Hold != seal || p.Epoch != epoch || p.Link != k || p.Approval != f.review {
			t.Fatal("unsafe isolation signal")
		}
		return nil
	}
	return f
}

// Build synthetic rows from the existing independent two-port fixture, not
// from the implementation's cycleProjection. Check every read verb and key.
func (f *cycleLab) snapshot(query cycleSelection) []byte {
	t := f.t
	t.Helper()
	raw, err := query.encode()
	check(t, err)
	return f.snapshotBytes(raw)
}

func (f *cycleLab) snapshotBytes(raw []byte) []byte {
	t := f.t
	t.Helper()
	q, err := strictActivationObject(raw)
	check(t, err)
	id := q["id"].(string)
	params := q["params"].([]any)
	if !validID(id) || f.seen[id] || q["method"] != "transact" || len(q) != 3 || params[0] != "Open_vSwitch" {
		t.Fatal("unsafe read envelope")
	}
	f.seen[id] = true
	db := labDB()
	db["id"] = id
	i := f.target.Intent
	ids := i.Pin.ids()
	expected := ids[:]
	if f.stage != cutBefore {
		expected = append(expected, rowID(202), rowID(201))
		seq := 41 + int(f.stage)
		row(db, 0)["cur_cfg"], row(db, 0)["next_cfg"] = seq, seq
		row(db, 0)["_version"], row(db, 1)["_version"] = uuidAtom(rowID(121)), uuidAtom(rowID(122))
		var pr, ir []any
		if f.stage == cutInserted {
			row(db, 0)["_version"], row(db, 1)["_version"] = uuidAtom(rowID(111)), uuidAtom(rowID(112))
			row(db, 1)["ports"] = []any{"set", []any{uuidAtom(rowID(202)), uuidAtom(rowID(5)), uuidAtom(rowID(3))}}
			tags := i.tags()
			slices.Reverse(tags)
			labels := []any{"map", tags}
			pr = []any{ovsOp{"_uuid": uuidAtom(rowID(202)), "_version": uuidAtom(rowID(113)), "name": i.name(),
				"interfaces": uuidAtom(rowID(201)), "tag": 88, "vlan_mode": "access", "external_ids": labels,
				"trunks": emptySet(), "cvlans": emptySet(), "fake_bridge": false, "protected": false, "bond_mode": emptySet(), "lacp": emptySet()}}
			ir = []any{ovsOp{"_uuid": uuidAtom(rowID(201)), "_version": uuidAtom(rowID(114)), "name": i.name(),
				"type": "system", "ifindex": i.HostIndex, "mac_in_use": i.HostMAC, "mtu": 1500, "error": emptySet(), "external_ids": labels}}
		} else {
			pr, ir = []any{}, []any{}
		}
		db["result"] = append(db["result"].([]any), ovsOp{"rows": pr}, ovsOp{"rows": ir})
	}
	if len(params) != len(expected)+1 {
		t.Fatal("missing witness rows")
	}
	tables := [...]string{"Open_vSwitch", "Bridge", "Port", "Interface", "Port", "Interface", "Port", "Interface"}
	for j, u := range expected {
		op := params[j+1].(ovsOp)
		where := match("_uuid", uuidAtom(u))
		if j == 0 {
			where = append(where, []any{"bridges", "includes", uuidAtom(i.Pin.BridgeUUID)})
		}
		columns := []string{"_uuid", "_version"}
		if j < 6 || f.stage != cutRemoved {
			columns = slices.Sorted(maps.Keys(row(db, j)))
		}
		if len(op) != 4 || op["op"] != "select" || op["table"] != tables[j] || !reflect.DeepEqual(where, op["where"]) ||
			!bytes.Equal(frame(ovsOp{"c": op["columns"]}), frame(ovsOp{"c": columns})) {
			t.Fatal("unexpected selector", j)
		}
	}
	return frame(db)
}

func TestIsolatedCycleClosesWithoutPublishing(t *testing.T) {
	f := newCycleLab(t)
	profile := filepath.Join(f.s.dir, testID+".json")
	config := filepath.Join(filepath.Dir(f.s.dir), "instances", testID, "config")
	before, err := os.ReadFile(profile)
	check(t, err)
	proof, err := f.c.run(t.Context(), f.s, f.target)
	want := "review lock witness read0 arm read0 witness attach pin read1 witness remove read2 witness release"
	if proof == [32]byte{} || err != ErrPending || f.owner || f.stage != cutRemoved || strings.Join(f.events, " ") != want {
		t.Fatal("cycle failed", err, f.events)
	}
	checkActivationReport(t, f.s, f.watch.Plan.Hold.Digest)
	for path, want := range map[string][]byte{profile: before, config: []byte("lxc.net.0.type = empty\n")} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("published a runtime or profile change")
		}
	}
	if again, err := f.c.run(t.Context(), f.s, f.target); again != [32]byte{} || err != ErrPending || strings.Join(f.events, " ") != want {
		t.Fatal("replayed a pending attempt")
	}
}

func TestIsolatedCycleMissingBoundary(t *testing.T) {
	f := newCycleLab(t)
	for _, omit := range []func(*isolatedCycle){
		func(c *isolatedCycle) { c.review = nil }, func(c *isolatedCycle) { c.acquire = nil },
		func(c *isolatedCycle) { c.witness = nil }, func(c *isolatedCycle) { c.read = nil }, func(c *isolatedCycle) { c.attach = nil },
		func(c *isolatedCycle) { c.recovery.arm = nil }, func(c *isolatedCycle) { c.recovery.pin = nil },
		func(c *isolatedCycle) { c.recovery.remove = nil }, func(c *isolatedCycle) { c.recovery.isolate = nil },
	} {
		c := f.c
		omit(&c)
		if proof, err := c.run(t.Context(), f.s, f.target); proof != [32]byte{} || err != ErrInvalid || len(f.events) != 0 {
			t.Fatal("accepted absent boundary")
		}
	}
	for _, edit := range []func(*cycleTarget){
		func(x *cycleTarget) { x.Link.Identity[0]++ }, func(x *cycleTarget) { x.Link.Revision += 2 }, func(x *cycleTarget) { x.Link.UCI[0]++ },
		func(x *cycleTarget) { x.Link.HostNS = x.Link.PeerNS }, func(x *cycleTarget) { x.Link.PeerIndex++ },
		func(x *cycleTarget) { x.Link.HostKind = "dummy" }, func(x *cycleTarget) { x.Link.PeerName = "eth1" }, func(x *cycleTarget) { x.Link.PeerLinkNS++ },
		func(x *cycleTarget) { x.Link.HostIfLink++ }, func(x *cycleTarget) { x.Link.PeerIfLink++ },
		func(x *cycleTarget) { x.Link.PeerMAC = x.Link.HostMAC }, func(x *cycleTarget) { x.Link.Baseline = [32]byte{} },
		func(x *cycleTarget) { x.Intent.Approved.Revision += 2 },
		func(x *cycleTarget) { x.Link.Switch.NetNS++ }, func(x *cycleTarget) { x.Link.Switch.Start = 0 },
	} {
		x := f.target
		edit(&x)
		if proof, err := f.c.run(t.Context(), f.s, x); proof != [32]byte{} || err != ErrInvalid || len(f.events) != 0 {
			t.Fatal("accepted wrong target")
		}
	}
}

func TestIsolatedCycleRejectsReplayedReview(t *testing.T) {
	f := newCycleLab(t)
	review := f.c.review
	var old cycleConsent
	f.c.review = func(ctx context.Context, r cycleReview) (cycleConsent, error) {
		v, err := review(ctx, r)
		if old.Challenge == [32]byte{} {
			old = v
			v.OneIsolatedAttachAndRemove = false
			return v, err
		}
		return old, err
	}
	for n := 0; n < 2; n++ {
		if proof, err := f.c.run(t.Context(), f.s, f.target); proof != [32]byte{} || err != ErrReview || f.owner || len(f.events) != n+1 {
			t.Fatal("old or partial authorization accepted")
		}
	}
}

func TestIsolatedCycleFaults(t *testing.T) {
	private := errors.New("private diagnostic")
	for _, fault := range []string{"owner", "arm", "watch-expiry", "notice", "cancel-before", "changed-hold", "reply", "lost-reply", "cancel-after", "pin", "witness", "management", "remove", "remove-reply", "removed-link", "release"} {
		t.Run(fault, func(t *testing.T) {
			f := newCycleLab(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			original := f.c
			f.c.acquire = func(ctx context.Context, target cycleTarget) (cycleLease, error) {
				lease, err := original.acquire(ctx, target)
				end := lease.release
				if fault == "owner" {
					lease.epoch = [32]byte{}
				}
				if fault == "release" {
					lease.release = func(closeCtx context.Context) error { _ = end(closeCtx); return private }
				}
				return lease, err
			}
			f.c.recovery.arm = func(ctx context.Context, p rollbackPlan) (rollbackWatch, error) {
				w, err := original.recovery.arm(ctx, p)
				switch fault {
				case "arm":
					return w, private
				case "watch-expiry":
					w.Plan.Until = w.Plan.Until.Add(time.Second)
				case "cancel-before":
					cancel()
				case "changed-hold":
					check(t, os.Truncate(filepath.Join(f.s.dir, activationPendingName), 0))
				}
				return w, err
			}
			f.c.witness = func(ctx context.Context, n [32]byte) (cycleWitness, error) {
				w, err := original.witness(ctx, n)
				if fault == "notice" && w.Watch != [32]byte{} {
					w.Watch[0]++
				}
				if fault == "witness" && f.stage == cutInserted {
					w.Link.PeerNS++
				}
				if fault == "management" && f.stage == cutInserted {
					w.IndependentManagement = false
				}
				if fault == "removed-link" && f.stage == cutRemoved {
					w.Link.Baseline[1]++
				}
				return w, err
			}
			f.c.attach = func(ctx context.Context, grant switchGrant) ([]byte, error) {
				response, err := original.attach(ctx, grant)
				switch fault {
				case "lost-reply":
					return response, private
				case "reply":
					return response[:3], nil
				case "cancel-after":
					cancel()
				}
				return response, err
			}
			f.c.recovery.pin = func(ctx context.Context, b guardedRows, reply string) (guardedRows, error) {
				v, err := original.recovery.pin(ctx, b, reply)
				if fault == "pin" {
					v.Rows.Binding[0]++
				}
				return v, err
			}
			f.c.recovery.remove = func(ctx context.Context, b guardedRows, s withdrawalProposal) ([]byte, error) {
				response, err := original.recovery.remove(ctx, b, s)
				if fault == "remove" {
					return response, private
				}
				if fault == "remove-reply" {
					return append(response, '!'), nil
				}
				return response, err
			}
			proof, err := f.c.run(ctx, f.s, f.target)
			expected := ErrPending
			if fault == "owner" {
				expected = ErrLease
			}
			if proof != [32]byte{} || err != expected || f.owner {
				t.Fatal("failure promoted or leaked", f.events, err)
			}
			attach := slices.Contains([]string{"reply", "lost-reply", "cancel-after", "pin", "witness", "management", "remove", "remove-reply", "removed-link", "release"}, fault)
			remove := slices.Contains([]string{"cancel-after", "remove", "remove-reply", "removed-link", "release"}, fault)
			if (f.before == 1) != attach || (f.after == 1) != remove || f.before > 1 || f.after > 1 {
				t.Fatal("missing or unowned operation", f.events)
			}
			if slices.Contains(f.events, "isolate") != (fault != "owner" && fault != "release") {
				t.Fatal("missing fail-closed signal", f.events)
			}
			if fault != "owner" {
				expected := f.watch.Plan.Hold.Digest
				if fault == "changed-hold" {
					expected = [32]byte{}
				}
				checkActivationReport(t, f.s, expected)
			}
		})
	}
}

func TestIsolatedCycleRejectsSwitchDrift(t *testing.T) {
	for _, tc := range []struct {
		fault  string
		cut    cycleCut
		mutate func(ovsOp)
	}{
		{"stale-before", cutBefore, func(db ovsOp) { row(db, 3)["_version"] = uuidAtom(rowID(255)) }},
		{"late-config", cutInserted, func(db ovsOp) { row(db, 0)["cur_cfg"] = 41 }},
		{"foreign-uuid", cutInserted, func(db ovsOp) { row(db, 6)["_uuid"] = uuidAtom(rowID(900)) }},
		{"wrong-tag", cutInserted, func(db ovsOp) { row(db, 6)["tag"] = 44 }},
		{"other-port", cutInserted, func(db ovsOp) { row(db, 6)["interfaces"] = uuidAtom(rowID(7)) }},
		{"link-error", cutInserted, func(db ovsOp) { row(db, 7)["error"] = "not ready" }},
		{"wrong-owner", cutInserted, func(db ovsOp) { row(db, 7)["external_ids"] = []any{"map", []any{}} }},
		{"foreign-member", cutInserted, func(db ovsOp) { row(db, 1)["ports"].([]any)[1].([]any)[0] = uuidAtom(rowID(3)) }},
		{"no-version", cutInserted, func(db ovsOp) { delete(row(db, 7), "_version") }},
		{"stale-version", cutInserted, func(db ovsOp) { row(db, 7)["_version"] = uuidAtom(rowID(102)) }},
		{"duplicate-version", cutInserted, func(db ovsOp) { row(db, 7)["_version"] = uuidAtom(rowID(113)) }},
		{"shadow", cutInserted, func(db ovsOp) { db["result"].([]any)[6].(ovsOp)["rows"] = []any{row(db, 6), row(db, 6)} }},
		{"other-read", cutInserted, func(db ovsOp) { db["id"] = testID }},
		{"foreign-update", cutRemoved, func(db ovsOp) { row(db, 5)["_version"] = uuidAtom(rowID(222)) }},
		{"old-bridge", cutRemoved, func(db ovsOp) { row(db, 1)["_version"] = uuidAtom(rowID(111)) }},
		{"orphan", cutRemoved, func(db ovsOp) { db["result"].([]any)[7].(ovsOp)["rows"] = []any{row(db, 5)} }},
		{"missing-absence", cutRemoved, func(db ovsOp) { db["result"].([]any)[7].(ovsOp)["rows"] = nil }},
		{"partial", cutRemoved, func(db ovsOp) { db["result"] = db["result"].([]any)[:6] }},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			f := newCycleLab(t)
			read := f.c.read
			f.c.read = func(ctx context.Context, request cycleSelection) ([]byte, error) {
				raw, err := read(ctx, request)
				if f.stage == tc.cut {
					data, decodeErr := strictActivationObject(raw)
					check(t, decodeErr)
					tc.mutate(data)
					raw = frame(data)
				}
				return raw, err
			}
			proof, err := f.c.run(t.Context(), f.s, f.target)
			if proof != [32]byte{} || f.owner || f.stage != tc.cut {
				t.Fatal("drift accepted", f.events)
			}
			if tc.cut == cutBefore {
				if err != ErrChanged || slices.Contains(f.events, "arm") {
					t.Fatal("armed on stale input")
				}
				return
			}
			if err != ErrPending || !slices.Contains(f.events, "isolate") {
				t.Fatal("missing isolation request", f.events)
			}
			checkActivationReport(t, f.s, f.watch.Plan.Hold.Digest)
		})
	}
}

func TestIsolatedCycleCompetingApprovals(t *testing.T) {
	f := newCycleLab(t)
	// Simulate a second review on the very same target while the first
	// waits. Exactly one attempt may reach the supervisor or either CAS.
	first := f.c
	first.review = func(ctx context.Context, r cycleReview) (cycleConsent, error) {
		v, err := f.c.review(ctx, r)
		proof, otherErr := f.c.run(ctx, f.s, f.target)
		if otherErr != ErrPending || proof == [32]byte{} || v.Challenge == f.review {
			t.Fatal("missing independent second approval")
		}
		return v, err
	}
	if proof, err := first.run(t.Context(), f.s, f.target); err != ErrPending || proof != [32]byte{} || f.before != 1 || f.after != 1 {
		t.Fatal("stale first approval was reused", f.events)
	}
}
