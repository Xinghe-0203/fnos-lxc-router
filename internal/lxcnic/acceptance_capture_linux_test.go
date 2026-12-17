package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Fragmented, SELECT-only streams, never a daemon or network device.
func (f *cycleLab) captureWire(fault string, opens *int) switchDial {
	return func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
		*opens++
		first := *opens == 1
		peer := f.target.Link.Switch
		count := 0
		endpoint := func() (switchEndpoint, error) {
			count++
			if (fault == "peer-before" && first) || (fault == "peer-after" && !first && count == 2) {
				peer.Start++
			}
			return peer, nil
		}
		stream := &selectStream{t: f.t, respond: func(q []byte) []byte {
			if fault == "peer-before" {
				f.t.Fatal("unexpected SELECT to a different peer")
			}
			if !first {
				raw := f.snapshotBytes(q)
				if fault == "bad-reply" {
					return append(raw[:len(raw)-1], []byte(`,"error":null}`)...)
				}
				return bytes.Replace(raw, []byte("{"), []byte("{  "), 1)
			}
			req, err := strictActivationObject(q)
			check(f.t, err)
			id := req["id"].(string)
			want, err := selectOnly(f.target.Intent.Pin, id)
			check(f.t, err)
			if !bytes.Equal(want, q) {
				f.t.Fatal("wrong preflight")
			}
			f.seen[id] = true
			db := labDB()
			db["id"] = id
			if fault == "baseline" {
				row(db, 1)["_version"] = uuidAtom(rowID(810))
			}
			return frame(db)
		}}
		return stream, endpoint, nil
	}
}

// Use the actual direct-child protocol and separately retained controller
// and supervisor journals. Only the topology and peer observations are fake.
func TestSupervisorCaptureOperator(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprintf("controllerLost=%v", lost), func(t *testing.T) {
			f := newCycleLab(t)
			f.target.Intent.Attempt[15] = 1
			if lost {
				f.target.Intent.Attempt[15] = 3 // TestOperatorWorker exits after handoff
			}
			o := operatorInputs{supervisorInputs: supervisorInputs{catalog: f.s, target: f.target, epoch: [32]byte{41}}}
			vault := o.privateVault().dir
			check(t, os.Mkdir(vault, 0700))
			opens := 0
			c, err := f.captureWire("", &opens).captureSupervisor(t.Context(), f.target, o.epoch)
			check(t, err)
			if c.before != f.observation() {
				t.Fatal("different preflight")
			}
			o.read = c.read
			o.review = f.c.review
			o.approve = func(_ context.Context, r operatorReview) (cycleConsent, error) {
				return cycleConsent{Consent{r.Challenge, true, true, true, true}, true}, nil
			}
			o.bind = func(ctx context.Context, w rollbackWatch) error {
				f.watch, f.stage = w, cutInserted
				return c.bind(ctx, w)
			}
			o.witness = func(_ context.Context, nonce [32]byte) (cycleWitness, error) {
				return cycleWitness{o.epoch, nonce, f.watch.ID, f.target.Link, true, true, true, true}, nil
			}
			o.isolate = func(context.Context, rollbackPlan) error { return nil }
			_, withdraw := f.memoryChannel(supervisorWithdraw, func(raw []byte) []byte {
				f.stage = cutRemoved
				return raw
			})
			o.remove = func(ctx context.Context, grant switchGrant) ([]byte, error) {
				raw, err := withdraw(ctx, grant)
				if err != nil || c.withdrawn(grant.order, raw) != nil {
					return nil, ErrPending
				}
				return raw, nil
			}
			proof, err := (operatorScope{f.s}).supervise(t.Context(), o)
			if err != ErrPending || (proof.AfterLoss != [32]byte{}) != lost || opens != 4 {
				t.Fatal("wrong exercise result", err, opens)
			}
			r, err := c.finish(proof)
			check(t, err)
			if r.Schema != captureSchema || r.Evidence != proof || r.Bound.Watch != f.watch ||
				r.Bound.Watch.Plan.Link.Baseline != f.target.Link.Baseline {
				t.Fatal("unbound supervisor result")
			}
			if _, err := c.finish(proof); err != ErrPending {
				t.Fatal("second publication")
			}
			load := func(dir, name string) []byte {
				b, err := os.ReadFile(filepath.Join(dir, name))
				check(t, err)
				return b
			}
			a := OVSArchive{
				SupervisorArm:           load(vault, ".armed"),
				SupervisorReceiptSHA256: fmt.Sprintf("%x", sha256.Sum256(load(vault, activationInsertName))),
				Pending:                 load(f.s.dir, activationPendingName), Inserted: load(f.s.dir, activationInsertName),
				Reads: r.Reads, UndoSHA256: r.UndoSHA256, UndoReply: r.UndoReply,
			}
			got, err := InspectOVSArchive(a)
			check(t, err)
			if got.PortUUID != r.Bound.Rows.Port || got.InterfaceUUID != r.Bound.Rows.Intf {
				t.Fatal("different rows")
			}
			var arm supervisorArm
			check(t, json.Unmarshal(a.SupervisorArm, &arm))
			if arm.Watch != digest(r.Bound.Watch) || arm.PID == os.Getpid() {
				t.Fatal("wrong supervisor provenance")
			}
			for _, read := range a.Reads {
				if !bytes.HasPrefix(read.Reply, []byte("{  ")) {
					t.Fatal("reencoded capture")
				}
			}
		})
	}
}

func TestSupervisorCaptureRejectsSubstitution(t *testing.T) {
	for _, fault := range []string{"peer-before", "baseline", "no-epoch", "peer-after", "bad-reply",
		"expired", "wrong-selector", "reused-id", "insert-id", "repeated-before", "wrong-epoch",
		"wrong-binding", "wrong-link", "wrong-watch", "lost-reply", "wrong-fence", "undo-id",
		"mixed-results", "no-proof", "unrelated-proof"} {
		t.Run(fault, func(t *testing.T) {
			f := newCycleLab(t)
			ctx := t.Context()
			_, order := f.wireOrders()
			w := order.watch
			epoch := w.Plan.Epoch
			opens := 0
			if fault == "no-epoch" {
				epoch = [32]byte{}
			}
			c, err := f.captureWire(fault, &opens).captureSupervisor(ctx, f.target, epoch)
			if fault == "baseline" || fault == "peer-before" || fault == "no-epoch" {
				if c != nil || err != ErrPending || (opens == 0) != (fault == "no-epoch") {
					t.Fatal("unsafe preflight")
				}
				return
			}
			check(t, err)
			defer func() {
				n := opens
				if _, err := c.finish(operatorEvidence{}); err != ErrPending {
					t.Error("usable rejected evidence")
				}
				if _, err := c.read(ctx, cycleSelection{f.target.Intent, cutBefore, ownedRows{}, testID, nil}); err != ErrPending || n != opens {
					t.Error("replayed acquisition")
				}
			}()
			q := cycleSelection{f.target.Intent, cutBefore, ownedRows{}, testID, nil}
			switch fault {
			case "expired":
				c.until = time.Now().Add(-time.Second)
			case "wrong-selector":
				q.intent.Attempt[2]++
			case "reused-id":
				q.id = c.record.Preflight.ID
			case "insert-id":
				q.id = c.insertID
			}
			raw, err := c.read(ctx, q)
			switch fault {
			case "peer-after", "bad-reply", "expired", "wrong-selector", "reused-id", "insert-id":
				if err != ErrPending || raw != nil || (opens == 2) != (fault == "peer-after" || fault == "bad-reply") {
					t.Fatal("accepted wrong read or queried before checking")
				}
				return
			}
			check(t, err)
			raw[0] = '!'
			if c.record.Reads[0].Reply[0] != '{' {
				t.Fatal("caller mutated readback")
			}
			switch fault {
			case "repeated-before":
				if _, err := c.read(ctx, q); err != ErrPending || opens != 2 {
					t.Fatal("repeated pre-attach SELECT")
				}
				return
			case "wrong-epoch":
				w.Plan.Epoch[1]++
			case "wrong-link":
				w.Plan.Link.Baseline[0]++
			case "wrong-binding":
				w.Plan.Hold.Digest[0]++
			}
			err = c.bind(ctx, w)
			if fault == "wrong-epoch" || fault == "wrong-link" || fault == "wrong-binding" {
				if err != ErrPending {
					t.Fatal("mixed supervision")
				}
				return
			}
			check(t, err)
			f.stage = cutInserted
			after, err := cycleReader(c.read).observe(ctx, f.target.Intent, f.stage, order.current.Rows)
			check(t, err)
			undo, err := f.target.Intent.rollback(after)
			check(t, err)
			reply := frame(txReply(undo))
			switch fault {
			case "wrong-watch":
				order.watch.ID[1]++
			case "lost-reply":
				reply = nil
			case "wrong-fence":
				order.fence[1]++
			}
			err = c.withdrawn(order, reply)
			if fault == "wrong-watch" || fault == "lost-reply" || fault == "wrong-fence" {
				if err != ErrPending {
					t.Fatal("invalid withdrawal")
				}
				return
			}
			check(t, err)
			reply[0] = '!'
			if c.record.UndoReply[0] != '{' {
				t.Fatal("caller mutated withdrawal")
			}
			f.stage = cutRemoved
			if fault == "undo-id" {
				if _, err := c.read(ctx, cycleSelection{f.target.Intent, f.stage, order.current.Rows, undo.id, nil}); err != ErrPending || opens != 3 {
					t.Fatal("withdrawal ID replay")
				}
				return
			}
			restored, err := cycleReader(c.read).observe(ctx, f.target.Intent, f.stage, order.current.Rows)
			check(t, err)
			var e operatorEvidence
			if fault == "mixed-results" {
				e.Ordinary = isolatedRemovalDigest(order.binding(), after, restored)
				e.AfterLoss = e.Ordinary
			} else if fault == "unrelated-proof" {
				e.Ordinary[0] = 1
			}
			if _, err := c.finish(e); err != ErrPending {
				t.Fatal("mismatched exit evidence")
			}
		})
	}
}

// A stuck observation cannot queue a second reader, and cancellation must
// not permit a new observation after a response may have been lost.
func TestSupervisorCaptureNoQueue(t *testing.T) {
	f := newCycleLab(t)
	opens := 0
	c, err := f.captureWire("", &opens).captureSupervisor(t.Context(), f.target, [32]byte{41})
	check(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	inflight := make(chan struct{})
	c.source = func(ctx context.Context, _ cycleSelection) ([]byte, error) {
		close(inflight)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	q := cycleSelection{f.target.Intent, cutBefore, ownedRows{}, testID, nil}
	done := make(chan error, 1)
	go func() {
		_, err := c.read(ctx, q)
		done <- err
	}()
	select {
	case <-inflight:
	case <-ctx.Done():
		t.Fatal("reader did not start")
	}
	if _, err := c.read(ctx, q); err != ErrPending || ctx.Err() != nil {
		t.Fatal("queued a concurrent acquisition")
	}
	cancel()
	if err := <-done; err != ErrPending {
		t.Fatal("cancelled read accepted")
	}
	if _, err := c.read(t.Context(), q); err != ErrPending {
		t.Fatal("retried after cancellation")
	}
}
