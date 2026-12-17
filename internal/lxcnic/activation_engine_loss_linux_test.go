//go:build linux && ovsfixture

package lxcnic

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcprobe"
)

// Feed both adapters fragmented wire frames rather than predecoded observations.
func engineWire(t *testing.T, reply func([]byte) []byte) switchDial {
	return func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
		return &selectStream{t: t, respond: reply}, func() (switchEndpoint, error) { return sampleEndpoint(), nil }, nil
	}
}

// A separate process runs the coordinator. Only its parent owns the memory
// engine, so a real controller exit cannot silently reset the database.
func TestEngineControllerChild(t *testing.T) {
	if os.Getenv("FNOS_OVS_MEMORY_CHILD") != "1" {
		return
	}
	pipe := os.NewFile(3, "events")
	if pipe == nil {
		t.Fatal("no controller pipe")
	}
	defer pipe.Close()
	enc, dec := json.NewEncoder(pipe), json.NewDecoder(io.LimitReader(os.Stdin, 128<<10))
	var in childExercise
	check(t, dec.Decode(&in))
	dir, err := os.Getwd()
	check(t, err)
	if filepath.Base(dir) != "nic" || !in.Target.valid() {
		t.Fatal("invalid private catalog")
	}
	f := cycleLabAt(t, storage{dir: dir, owner: uint32(os.Geteuid())}, in.Target)
	original := f.c
	f.c.review = func(ctx context.Context, r cycleReview) (cycleConsent, error) {
		expected, err := original.review(ctx, r)
		check(t, err)
		check(t, enc.Encode(r))
		var got cycleConsent
		check(t, dec.Decode(&got))
		if got != expected {
			t.Fatal("approval drift")
		}
		return got, nil
	}
	f.c.recovery.arm = func(ctx context.Context, p rollbackPlan) (rollbackWatch, error) {
		_, err := original.recovery.arm(ctx, p)
		check(t, err)
		check(t, enc.Encode(p))
		check(t, dec.Decode(&f.watch))
		return f.watch, nil
	}
	i := f.target.Intent
	controller := engineWire(t, func(q []byte) []byte {
		check(t, enc.Encode(q))
		var raw []byte
		check(t, dec.Decode(&raw))
		return raw
	})
	before, err := controller.preflight(t.Context(), i.Pin)
	check(t, err)
	read, attach := controller.isolatedChannel(before, f.target, controllerInsert)
	if read == nil || attach == nil {
		t.Fatal("unbound controller")
	}
	f.c.read = func(ctx context.Context, s cycleSelection) ([]byte, error) {
		if s.cut == cutInserted {
			// Simulate process loss with no deferred cleanup.
			os.Exit(73)
		}
		return read(ctx, s)
	}
	f.c.attach = attach
	f.c.recovery.pin = func(_ context.Context, b guardedRows, raw string) (guardedRows, error) {
		if in.Fault == "before-pin" {
			os.Exit(73)
		}
		check(t, enc.Encode(childReply{b, raw}))
		var bound guardedRows
		check(t, dec.Decode(&bound))
		if in.Fault == "no-local" {
			os.Exit(73)
		}
		return bound, nil
	}
	_, err = f.c.run(t.Context(), f.s, f.target)
	t.Fatal("expected lost controller, got", err)
}

// The endpoint identity, link observations, containment and cur_cfg
// acknowledgements remain synthetic. OVS executes the actual CAS and SELECT
// arrays and generates every UUID/version; neither process guesses a row.
func TestOVSDBControllerLoss(t *testing.T) {
	for _, fault := range []string{"abrupt", "delayed", "reload-drift", "before-pin", "no-local", "no-ack", "no-device", "owner-changed", "stale-cas", "lost-reply", "no-remove-ack", "peer-before-send", "peer-after-send", "replaced-receipt", "replaced-fence", "replaced-after-commit"} {
		t.Run(fault, func(t *testing.T) { runMemoryLoss(t, fault) })
	}
}

func runMemoryLoss(t *testing.T, fault string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	db, transact, p := engineLab(t)
	pre, err := engineWire(t, db).preflight(ctx, p)
	check(t, err)
	m, l, r := fixture(t)
	m.observe = func(ctx context.Context, name string, n guest.Network) (lxcprobe.SelectedBridge, error) {
		if !l.held || name != p.Local.Name || guest.Validate(n) != nil || ctx.Err() != nil {
			t.Fatal("wrong fixture lease")
		}
		return p.anchor(), nil
	}
	approval, err := m.Stage(ctx, r, approve)
	check(t, err)
	d, err := m.store.lock()
	check(t, err)
	i := testPortIntent(t, p, pre.State)
	i.Saved, i.Approved = d.records[r.ID], approval
	d.close()
	target := labTarget(i)
	target.Link.Switch = pre.Endpoint
	target.Link.HostNS, target.Link.PeerLinkNS = pre.Endpoint.NetNS, pre.Endpoint.NetNS
	f := cycleLabAt(t, m.store, target)
	vault := (supervisorInputs{catalog: m.store}).privateVault()
	check(t, os.Mkdir(vault.dir, 0700))
	exe, err := os.Executable()
	check(t, err)
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestEngineControllerChild$")
	cmd.Dir = m.store.dir
	cmd.Env = []string{"FNOS_OVS_MEMORY_CHILD=1", "GORACE=atexit_sleep_ms=0 halt_on_error=1"}
	cmd.Stderr = os.Stderr
	a, b, err := os.Pipe()
	check(t, err)
	defer b.Close()
	defer a.Close()
	c, dw, err := os.Pipe()
	check(t, err)
	defer c.Close()
	defer dw.Close()
	cmd.Stdin = a
	cmd.ExtraFiles = []*os.File{dw}
	check(t, cmd.Start())
	supervised := false
	defer func() {
		if !supervised {
			cancel()
			_ = cmd.Wait()
		}
	}()
	check(t, a.Close())
	check(t, dw.Close())
	enc, dec := json.NewEncoder(b), json.NewDecoder(io.LimitReader(c, 128<<10))
	check(t, enc.Encode(childExercise{f.target, fault}))
	// The child does not inherit a successful preflight. Check that it
	// actually obtained an independent, matching before-image.
	var initial []byte
	check(t, dec.Decode(&initial))
	obj, err := strictActivationObject(initial)
	check(t, err)
	lastID, _ := obj["id"].(string)
	expected, err := selectOnly(p, lastID)
	check(t, err)
	if !bytes.Equal(initial, expected) {
		t.Fatal("unexpected controller preflight")
	}
	check(t, enc.Encode(db(initial)))
	var review cycleReview
	check(t, dec.Decode(&review))
	consent, err := f.c.review(ctx, review)
	check(t, err)
	check(t, enc.Encode(consent))
	readBefore := func() {
		t.Helper()
		var q []byte
		check(t, dec.Decode(&q))
		req, err := strictActivationObject(q)
		check(t, err)
		id, _ := req["id"].(string)
		expect, err := (cycleSelection{i, cutBefore, ownedRows{}, id, nil}).encode()
		check(t, err)
		if !bytes.Equal(q, expect) || lastID == id {
			t.Fatal("unexpected controller read")
		}
		lastID = id
		check(t, enc.Encode(db(q)))
	}
	readBefore()
	var plan rollbackPlan
	check(t, dec.Decode(&plan))
	// The driver is single-threaded. Service all calls on the main test
	// goroutine; a failed fixture must not strand the supervisor in Wait.
	type query struct {
		wire   []byte
		write  bool
		result chan []byte
	}
	requests := make(chan query)
	rpc := func(wire []byte, write bool) []byte {
		q := query{wire, write, make(chan []byte, 1)}
		select {
		case requests <- q:
		case <-ctx.Done():
			return nil
		}
		select {
		case raw := <-q.result:
			return raw
		case <-ctx.Done():
			return nil
		}
	}
	var rows ownedRows
	var watch atomic.Pointer[rollbackWatch]
	var isolated atomic.Int32
	var submitted atomic.Bool
	s := supervisorInputs{target: f.target, approval: consent, epoch: [32]byte{41}, catalog: m.store}
	supervisor := engineWire(t, func(raw []byte) []byte {
		// Only the supervisor's rollback is allowed to mutate. Verify the
		// exact SELECT representation outside the adapter before forwarding.
		var header struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &header) != nil {
			return nil
		}
		for _, cut := range []cycleCut{cutInserted, cutRemoved} {
			selectBytes, err := (cycleSelection{i, cut, rows, header.ID, nil}).encode()
			if err == nil && bytes.Equal(selectBytes, raw) {
				return rpc(raw, false)
			}
		}
		if watch.Load() == nil || isolated.Load() != 1 {
			return nil
		}
		submitted.Store(true)
		reply := rpc(raw, true)
		if fault == "lost-reply" {
			return nil
		}
		return reply
	})
	// Simulate a daemon generation change at the withdrawal connection,
	// once before handing it any bytes, once after a successful commit.
	if fault == "peer-before-send" || fault == "peer-after-send" {
		open := supervisor
		supervisor = func(ctx context.Context) (net.Conn, func() (switchEndpoint, error), error) {
			conn, peer, err := open(ctx)
			_, fenceErr := os.Lstat(filepath.Join(vault.dir, ".withdrawal-attempted"))
			return conn, func() (switchEndpoint, error) {
				got, err := peer()
				if fenceErr == nil && (fault == "peer-before-send" || submitted.Load()) {
					got.Start++
				}
				return got, err
			}, err
		}
	}
	fresh, err := engineWire(t, db).preflight(ctx, p)
	check(t, err)
	if fresh != pre {
		t.Fatal("supervisor preflight drift")
	}
	s.read, s.remove = supervisor.isolatedChannel(fresh, f.target, supervisorWithdraw)
	// Swap a synthetic journal inode, keeping the original bytes.
	var switched atomic.Bool
	replace := func(name string) error {
		path := filepath.Join(vault.dir, name)
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.Rename(path, filepath.Join(filepath.Dir(vault.dir), "old-journal")); err != nil {
			return err
		}
		if err := os.WriteFile(path, b, 0600); err != nil {
			return err
		}
		switched.Store(true)
		return nil
	}
	s.witness = func(_ context.Context, nonce [32]byte) (cycleWitness, error) {
		if fault == "replaced-fence" && !switched.Load() {
			if _, err := os.Stat(filepath.Join(vault.dir, ".withdrawal-attempted")); err == nil {
				if err := replace(".withdrawal-attempted"); err != nil {
					return cycleWitness{}, err
				}
			}
		}
		w := watch.Load()
		if w == nil || isolated.Load() != 1 {
			return cycleWitness{}, ErrPending
		}
		return cycleWitness{s.epoch, nonce, w.ID, f.target.Link, true, true, true, true}, nil
	}
	s.isolate = func(_ context.Context, p rollbackPlan) error {
		if p != plan || isolated.Add(1) != 1 {
			return ErrPending
		}
		if fault == "replaced-receipt" {
			return replace(activationInsertName)
		}
		return nil
	}
	g, err := s.armChild(cmd, plan)
	check(t, err)
	supervised = true
	watch.Store(&g.watch)
	check(t, enc.Encode(g.watch))
	readBefore()
	var insert []byte
	check(t, dec.Decode(&insert))
	tx, err := i.attach()
	check(t, err)
	if !bytes.Equal(insert, tx.request) {
		t.Fatal("unreviewed attachment")
	}
	reply := db(insert)
	rows, err = tx.result(reply)
	check(t, err)
	late := fault == "delayed" || fault == "reload-drift"
	if fault != "no-ack" && !late {
		transact(engineUpdate("Open_vSwitch", p.DatabaseUUID, ovsOp{"cur_cfg": 42}))
	}
	if fault != "no-device" && !late {
		transact(engineUpdate("Interface", rows.Intf, ovsOp{"ifindex": i.HostIndex, "mac_in_use": i.HostMAC, "mtu": p.MTU}))
	}
	if fault == "owner-changed" {
		transact(engineUpdate("Port", rows.Port, ovsOp{"external_ids": []any{"map", []any{}}}))
	}
	check(t, enc.Encode(reply))
	var event childReply
	if fault != "before-pin" {
		check(t, dec.Decode(&event))
		if event.Bound.Rows != rows || event.Raw != string(reply) {
			t.Fatal("altered insert evidence")
		}
		got, err := g.pin(ctx, event.Bound, event.Raw)
		check(t, err)
		check(t, enc.Encode(got))
	}
	writes, reads := 0, 0
	var proof [32]byte
wait:
	for {
		select {
		case <-ctx.Done():
			t.Fatal("lost controller timeout")
		case proof = <-g.done:
			break wait
		case q := <-requests:
			if !q.write {
				reads++
				raw := db(q.wire)
				// OVSDB has committed. Independently advance the simulated
				// daemon only after sampling the old cur_cfg and empty columns.
				if late {
					switch reads {
					case 1:
						transact(engineUpdate("Interface", rows.Intf, ovsOp{"ifindex": i.HostIndex, "mac_in_use": i.HostMAC, "mtu": p.MTU}))
						if fault == "reload-drift" {
							transact(engineUpdate("Port", rows.Port, ovsOp{"tag": 89}))
							transact(engineUpdate("Port", rows.Port, ovsOp{"tag": 88}))
						}
					case 2:
						transact(engineUpdate("Open_vSwitch", p.DatabaseUUID, ovsOp{"cur_cfg": 42}))
					case 4:
						transact(engineUpdate("Open_vSwitch", p.DatabaseUUID, ovsOp{"cur_cfg": 43}))
					}
				}
				q.result <- raw
				continue
			}
			writes++
			if writes != 1 || isolated.Load() != 1 {
				t.Fatal("duplicate or uncontained withdrawal")
			}
			if _, err := os.Stat(filepath.Join(vault.dir, ".withdrawal-attempted")); err != nil {
				t.Fatal("missing pre-dispatch fence")
			}
			// Use the engine's independent before-image to reconstruct
			// exactly the one authorized withdrawal request.
			current, err := engineWire(t, db).observer(fresh, i).observe(ctx, i, cutInserted, rows)
			check(t, err)
			expected, err := i.rollback(current)
			check(t, err)
			if !bytes.Equal(q.wire, expected.request) {
				t.Fatal("unreviewed withdrawal")
			}
			if fault == "stale-cas" {
				// Same visible tag, new version between select and mutation.
				transact(engineUpdate("Port", rows.Port, ovsOp{"tag": 89}))
				transact(engineUpdate("Port", rows.Port, ovsOp{"tag": 88}))
			}
			out := db(q.wire)
			if fault == "stale-cas" {
				if !bytes.Contains(out, []byte("timed out")) {
					t.Fatalf("stale mutation not refused: %s", out)
				}
			} else if fault != "no-remove-ack" && !late {
				transact(engineUpdate("Open_vSwitch", p.DatabaseUUID, ovsOp{"cur_cfg": 43}))
			}
			if fault == "replaced-after-commit" {
				check(t, replace(".withdrawal-attempted"))
			}
			q.result <- out
		}
	}
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 73 || cmd.ProcessState.Pid() != g.arm.PID || isolated.Load() != 1 {
		t.Fatal("missing child wait or isolation")
	}
	wantWrites, wantReads, wantCount := 0, 1, 3
	if switched.Load() != (fault == "replaced-receipt" || fault == "replaced-fence" || fault == "replaced-after-commit") {
		t.Fatal("fault injection did not run exactly as requested")
	}
	switch fault {
	case "delayed":
		wantWrites, wantReads, wantCount = 1, 5, 2
	case "reload-drift":
		wantReads = 2
	case "no-ack":
		wantReads = maxReadyReads
	case "no-remove-ack":
		wantWrites, wantReads, wantCount = 1, 1+maxReadyReads, 2
	case "abrupt", "replaced-after-commit":
		wantWrites, wantReads, wantCount = 1, 2, 2
	case "lost-reply", "peer-after-send":
		wantWrites, wantCount = 1, 2
	case "stale-cas":
		wantWrites = 1
	case "before-pin", "no-local", "replaced-receipt":
		wantReads = 0
	}
	if writes != wantWrites || submitted.Load() != (writes != 0) || reads != wantReads || (proof != [32]byte{}) != (fault == "abrupt" || fault == "delayed") {
		t.Fatal("unexpected supervisor outcome", writes, reads, proof != [32]byte{}, "fenced", g.fence != [32]byte{})
	}
	checkActivationReport(t, m.store, plan.Hold.Digest)
	wantVaultErr := ErrPending
	if fault == "before-pin" {
		// No insert sidecar yet. The arm alone still forbids reuse.
		wantVaultErr = ErrPrivate
	}
	if d, err := vault.lock(); d != nil || err != wantVaultErr {
		t.Fatal("supervisor state was reusable", err)
	}
	// An attempt fenced before connecting is spent even if the peer no
	// longer matches. Pre-authorization refusals never create this fence.
	fence, err := os.Lstat(filepath.Join(vault.dir, ".withdrawal-attempted"))
	wantFence := wantWrites == 1 || fault == "peer-before-send" || fault == "replaced-fence"
	if wantFence && (err != nil || fence.Mode() != 0600 || fence.Size() == 0) ||
		!wantFence && !os.IsNotExist(err) {
		t.Fatal("unexpected dispatch fence", err)
	}
	wantJournal := OVSMatchingCopies
	switch {
	case fault == "before-pin":
		wantJournal = OVSIntentOnly
	case fault == "no-local":
		wantJournal = OVSSupervisorCopy
	case wantFence:
		wantJournal = OVSWithdrawalMarker
	}
	checkHoldObservation(t, m.store, approval, OVSArchiveRef{}, wantJournal)
	if _, err := g.ordinary(ctx, event.Bound, withdrawalProposal{}); err != ErrPending {
		t.Fatal("late retry authorized")
	}
	// Confirm the engine generation independently. A lost response or an
	// unchanged cur_cfg must not be mistaken for a failed database commit.
	dbRow := transact(ovsOp{"op": "select", "table": "Open_vSwitch", "columns": []string{"cur_cfg", "next_cfg"}, "where": match("_uuid", uuidAtom(p.DatabaseUUID))})[0].(ovsOp)["rows"].([]any)
	next := float64(i.Before.Sequence + 1)
	if wantCount == 2 {
		next++
	}
	cur := next
	if fault == "no-ack" || fault == "no-remove-ack" {
		cur--
	}
	if len(dbRow) != 1 || dbRow[0].(ovsOp)["next_cfg"] != next || dbRow[0].(ovsOp)["cur_cfg"] != cur {
		t.Fatal("incorrect generation after loss", dbRow)
	}
	for _, table := range []string{"Port", "Interface"} {
		all := transact(ovsOp{"op": "select", "table": table, "columns": []string{"_uuid"}, "where": []any{}})[0].(ovsOp)["rows"].([]any)
		if len(all) != wantCount {
			t.Fatal("wrong surviving rows", table, len(all))
		}
		want := map[string]bool{p.Local.PortUUID: true, p.Uplink.PortUUID: true}
		own := rows.Port
		if table == "Interface" {
			want = map[string]bool{p.Local.InterfaceUUID: true, p.Uplink.InterfaceUUID: true}
			own = rows.Intf
		}
		if wantCount == 3 {
			want[own] = true
		}
		for _, row := range all {
			delete(want, row.(ovsOp)["_uuid"].([]any)[1].(string))
		}
		if len(want) != 0 {
			t.Fatal("wrong rows survived", table)
		}
	}
}
