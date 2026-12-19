package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func (f *cycleLab) observation() switchObservation {
	i := f.target.Intent
	return switchObservation{i.Pin, i.Before, f.target.Link.Switch}
}

// Route real controller and supervisor exercise frames through separate
// in-memory streams. The peer accepts exactly its own transaction or a
// freshly verified SELECT, never a free-form command or a real connection.
func (f *cycleLab) memoryChannel(role writeRole, sent func([]byte) []byte) (cycleReader, cycleWriter) {
	t, i := f.t, f.target.Intent
	tx, err := i.attach()
	if role == supervisorWithdraw {
		tx, err = i.rollback(labRemoval(t, i))
	}
	check(t, err)
	before := f.observation()
	open := switchDial(func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
		s := &selectStream{t: t, respond: func(raw []byte) []byte {
			if bytes.Equal(raw, tx.request) {
				return sent(frame(txReply(tx)))
			}
			return f.snapshotBytes(raw)
		}}
		return s, func() (switchEndpoint, error) { return before.Endpoint, nil }, nil
	})
	return open.isolatedChannel(before, f.target, role)
}

func (f *cycleLab) wireOrders() (switchOrder, switchOrder) {
	t, i := f.t, f.target.Intent
	h, err := sealActivation(i)
	check(t, err)
	w := rollbackWatch{rollbackPlan{h, f.target.Link, [32]byte{41}, [32]byte{89}, time.Now().Add(14 * time.Second).UTC()}, [32]byte{99}}
	insert, err := i.attach()
	check(t, err)
	current := labRemoval(t, i)
	undo, err := i.rollback(current)
	check(t, err)
	b := guardedRows{w, current.Rows, sha256.Sum256(frame(txReply(insert)))}
	return switchOrder{watch: w}, switchOrder{w, current, b.ReplySHA256, withdrawalFence(b, sha256.Sum256(undo.request))}
}

func TestIsolatedWireRefusesSubstitution(t *testing.T) {
	f := newCycleLab(t)
	before := f.observation()
	open := switchDial(func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
		t.Fatal("invalid authorization reached the stream")
		return nil, nil, nil
	})
	for _, edit := range []func(*switchObservation){
		func(o *switchObservation) { o.Endpoint.Socket.Inode++ },
		func(o *switchObservation) { o.Endpoint.NetNS++ },
		func(o *switchObservation) { o.Endpoint.Start++ },
		func(o *switchObservation) { o.State.Sequence++ },
	} {
		bad := before
		edit(&bad)
		if read, send := open.isolatedChannel(bad, f.target, controllerInsert); read != nil || send != nil {
			t.Fatal("bound a different observation")
		}
	}
	if read, send := open.isolatedChannel(before, f.target, 0); read != nil || send != nil {
		t.Fatal("accepted unspecified role")
	}
	insert, remove := f.wireOrders()
	_, admit := open.isolatedChannel(before, f.target, controllerInsert)
	_, withdraw := open.isolatedChannel(before, f.target, supervisorWithdraw)
	if admit == nil || withdraw == nil {
		t.Fatal("missing isolated channel")
	}
	allow := func(context.Context) bool { return true }
	reject := func(send cycleWriter, order switchOrder) {
		t.Helper()
		if raw, err := send.attempt(t.Context(), order, allow); raw != nil || err != ErrPending {
			t.Fatal("accepted an invalid order")
		}
	}
	reject(admit, remove)
	reject(withdraw, insert)
	for _, edit := range []func(*switchOrder){
		func(o *switchOrder) { o.watch.Plan.Epoch = [32]byte{} },
		func(o *switchOrder) { o.watch.Plan.Approval = [32]byte{} },
		func(o *switchOrder) { o.watch.ID = o.watch.Plan.Epoch },
		func(o *switchOrder) { o.watch.Plan.Approval = o.watch.ID },
		func(o *switchOrder) { o.watch.Plan.Link.Switch.Start++ },
		func(o *switchOrder) { o.watch.Plan.Hold.Digest[4]++ },
		func(o *switchOrder) { o.watch.Plan.Until = time.Now().UTC() },
		func(o *switchOrder) { o.watch.Plan.Until = time.Now().Add(time.Minute).UTC() },
		func(o *switchOrder) { o.receipt[0]++ },
		func(o *switchOrder) { o.fence[0]++ },
		func(o *switchOrder) { o.current.Current.Sequence++ },
		func(o *switchOrder) { o.current.Rows.Binding[0]++ },
		func(o *switchOrder) { o.current.Current.Versions[0] = before.State.Versions[1] },
		func(o *switchOrder) { o.current.Current.Versions[4] = rowID(723) },
		func(o *switchOrder) { o.current.IntfVersion = rowID(744) },
	} {
		a, b := insert, remove
		edit(&a)
		edit(&b)
		reject(admit, a)
		reject(withdraw, b)
	}
	if raw, err := admit(t.Context(), switchGrant{}); raw != nil || err != ErrPending {
		t.Fatal("accepted missing grant")
	}
	var saved switchGrant
	copyAttempt := cycleWriter(func(ctx context.Context, g switchGrant) ([]byte, error) {
		saved = g
		g.order.watch.Plan.Approval[0]++
		return admit(ctx, g)
	})
	reject(copyAttempt, insert)
	if raw, err := admit(t.Context(), saved); raw != nil || err != ErrPending {
		t.Fatal("retried a modified grant")
	}
}

func TestIsolatedWireOneAttempt(t *testing.T) {
	for _, fault := range []string{"ok", "bad-peer", "peer-rotated", "post-peer", "stale", "timeout", "short", "truncated", "wrong-id", "oversize"} {
		t.Run(fault, func(t *testing.T) {
			f := newCycleLab(t)
			insert, _ := f.wireOrders()
			tx, err := f.target.Intent.attach()
			check(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var dials, writes, checks atomic.Int32
			s := &selectStream{t: t, short: fault == "short", respond: func(q []byte) []byte {
				if writes.Add(1) != 1 || !bytes.Equal(q, tx.request) {
					t.Error("unexpected second or foreign write")
				}
				db := txReply(tx)
				switch fault {
				case "truncated":
					return []byte("{")
				case "wrong-id":
					db["id"] = "another"
				case "oversize":
					return append(bytes.Repeat([]byte{' '}, maxActivationReply), frame(db)...)
				}
				return frame(db)
			}}
			open := switchDial(func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
				dials.Add(1)
				return s, func() (switchEndpoint, error) {
					n := checks.Add(1)
					ep := f.target.Link.Switch
					if fault == "bad-peer" && n == 1 || fault == "peer-rotated" && n == 2 || fault == "post-peer" && n == 3 {
						ep.Start++
					}
					return ep, nil
				}, nil
			})
			_, send := open.isolatedChannel(f.observation(), f.target, controllerInsert)
			var saved switchGrant
			race := cycleWriter(func(ctx context.Context, g switchGrant) ([]byte, error) {
				saved = g
				result := make(chan bool, 8)
				for range cap(result) {
					go func() {
						raw, err := send(ctx, g)
						ok := err == nil && bytes.Equal(raw, frame(txReply(tx)))
						if !ok && (raw != nil || err != ErrPending) {
							t.Error("unfiltered outcome")
						}
						result <- ok
					}()
				}
				successes := 0
				for range cap(result) {
					if <-result {
						successes++
					}
				}
				if successes != 0 && (fault != "ok" || successes != 1) || successes == 0 && fault == "ok" {
					t.Fatal("wrong success count", successes)
				}
				return nil, ErrPending
			})
			_, _ = race.attempt(ctx, insert, func(context.Context) bool {
				if fault == "timeout" {
					cancel()
				}
				return fault != "stale"
			})
			if raw, err := send(t.Context(), saved); raw != nil || err != ErrPending {
				t.Fatal("reused a retired grant")
			}
			if raw, err := send.attempt(t.Context(), insert, func(context.Context) bool { return true }); raw != nil || err != ErrPending {
				t.Fatal("redialed the same channel with a fresh grant")
			}
			want := int32(1)
			switch fault {
			case "bad-peer", "peer-rotated", "stale", "timeout":
				want = 0
			}
			if dials.Load() != 1 || writes.Load() != want || !s.closed.Load() {
				t.Fatal("unexpected wire calls", dials.Load(), writes.Load())
			}
		})
	}
}

// A connection may take time. Revoke a previously valid authorization
// between the arm and the final send, or lose the answer after a real
// handoff to the in-memory stream. Nothing may be retried from disk.
func TestIsolatedWireRetainsUnknown(t *testing.T) {
	for _, fault := range []string{"lost", "journal-changed", "lost-witness"} {
		t.Run(fault, func(t *testing.T) {
			f := newCycleLab(t)
			tx, err := f.target.Intent.attach()
			check(t, err)
			path := filepath.Join(f.s.dir, activationPendingName)
			connections, writes := 0, 0
			witness := f.c.witness
			f.c.witness = func(ctx context.Context, nonce [32]byte) (cycleWitness, error) {
				w, err := witness(ctx, nonce)
				if connections == 3 && fault == "lost-witness" {
					w.Isolated = false
				}
				return w, err
			}
			open := switchDial(func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
				connections++
				if connections == 3 && fault == "journal-changed" {
					check(t, os.Truncate(path, 1))
				}
				s := &selectStream{t: t, respond: func(q []byte) []byte {
					if bytes.Equal(q, tx.request) {
						writes++
						return nil
					}
					return f.snapshotBytes(q)
				}}
				return s, func() (switchEndpoint, error) { return f.target.Link.Switch, nil }, nil
			})
			f.c.read, f.c.attach = open.isolatedChannel(f.observation(), f.target, controllerInsert)
			if proof, err := f.c.run(t.Context(), f.s, f.target); proof != [32]byte{} || err != ErrPending ||
				!slices.Contains(f.events, "isolate") || f.owner || slices.Contains(f.events, "pin") {
				t.Fatal("unknown admission was not held", f.events, err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatal("dropped pending marker", err)
			}
			if _, err := os.Stat(filepath.Join(f.s.dir, activationInsertName)); !os.IsNotExist(err) {
				t.Fatal("invented insertion receipt", err)
			}
			if proof, err := f.c.run(t.Context(), f.s, f.target); proof != [32]byte{} || err == nil || connections != 3 || writes > 1 || (writes == 1) != (fault == "lost") {
				t.Fatal("incorrect attempt count or replay", connections, writes, err)
			}
		})
	}
}

// net.Pipe is memory-only. Block after accepting the exact withdrawal,
// then cancel the caller. A successful receive is not a transaction ACK.
func TestIsolatedWireCancellationAfterHandoff(t *testing.T) {
	f := newCycleLab(t)
	_, remove := f.wireOrders()
	tx, err := f.target.Intent.rollback(remove.current)
	check(t, err)
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	check(t, server.SetDeadline(time.Now().Add(3*time.Second)))
	open := switchDial(func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
		return client, func() (switchEndpoint, error) { return f.target.Link.Switch, nil }, nil
	})
	_, send := open.isolatedChannel(f.observation(), f.target, supervisorWithdraw)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan bool, 1)
	go func() {
		raw, err := send.attempt(ctx, remove, func(context.Context) bool { return true })
		done <- raw == nil && err == ErrPending
	}()
	raw := make([]byte, len(tx.request))
	_, err = io.ReadFull(server, raw)
	check(t, err)
	if !bytes.Equal(raw, tx.request) {
		t.Fatal("wrong withdrawal")
	}
	cancel()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("cancellation manufactured success")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not interrupt the read")
	}
	if n, err := server.Read(raw); n != 0 || err != io.EOF {
		t.Fatal("uncertain socket still open", n, err)
	}
}
