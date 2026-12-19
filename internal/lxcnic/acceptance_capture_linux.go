package lxcnic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"time"
)

// Private supervisor evidence. This is NOT a route, forwarding or management
// witness. Bound includes the approved link baseline and database generation;
// those pins must still come from the independent owner. Never log, return to a
// controller or print this record. Only its digest may leave the supervisor.
type supervisorReadback struct {
	Schema     string
	Bound      guardedRows
	Preflight  OVSRead
	Reads      [3]OVSRead
	UndoSHA256 string
	UndoReply  []byte
	Evidence   operatorEvidence
}

const captureSchema = "fnos-lxc-supervisor-readback/v1"

// One preflight, three independent final SELECTs and a passive copy of the
// supervisor's own withdrawal reply. A bounded reload wait can precede a
// final SELECT but cannot fill its slot. No caller supplies wire bytes.
// The controller reads twice before attachment; it cannot reuse this sequence.
type supervisorCapture struct {
	before           switchObservation
	target           cycleTarget
	epoch            [32]byte
	source           cycleReader
	insertID, undoID string
	waitIDs          []string // discarded reload samples can never serve as fresh IDs
	mu               sync.Mutex
	until            time.Time
	stage            captureStage
	record           supervisorReadback
	after, restored  removalPin
}

type captureStage uint8

const (
	captureSpent captureStage = iota
	captureBefore
	captureBind
	captureInserted
	captureUndo
	captureRemoved
	captureFinish
)

// Reuse the constrained transport, requiring the already reviewed generation
// even on the first SELECT. An unrelated peer must not receive the query.
func (open switchDial) captureSupervisor(ctx context.Context, t cycleTarget, epoch [32]byte) (*supervisorCapture, error) {
	if open == nil || ctx == nil || ctx.Err() != nil || !t.valid() || epoch == [32]byte{} {
		return nil, ErrPending
	}
	until := time.Now().Add(90 * time.Second)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, ErrPending
	}
	id := hex.EncodeToString(nonce[:])
	pin := t.Intent.Pin
	wire, err := selectOnly(pin, id)
	if err != nil {
		return nil, ErrPending
	}
	insert, err := t.Intent.attach()
	if err != nil || id == insert.id {
		return nil, ErrPending
	}
	pinned := switchDial(func(ctx context.Context) (net.Conn, func() (switchEndpoint, error), error) {
		conn, peer, err := open(ctx)
		if err != nil || peer == nil {
			return conn, nil, ErrPending
		}
		return conn, func() (switchEndpoint, error) {
			got, err := peer()
			if err != nil || got != t.Link.Switch {
				return switchEndpoint{}, ErrPending
			}
			return got, nil
		}, nil
	})
	raw, endpoint, err := pinned.read(ctx, switchSelection{preflight: pin, id: id}, switchEndpoint{})
	if err != nil {
		return nil, ErrPending
	}
	state, err := verifySwitch(raw, id, pin)
	if err != nil || state != t.Intent.Before || ctx.Err() != nil {
		return nil, ErrPending
	}
	before := switchObservation{pin, state, endpoint}
	c := &supervisorCapture{before: before, target: t, epoch: epoch, source: open.observer(before, t.Intent),
		until: until, stage: captureBefore, insertID: insert.id}
	c.record.Schema = captureSchema
	c.record.Preflight = OVSRead{id, fmt.Sprintf("%x", sha256.Sum256(wire)), bytes.Clone(raw)}
	return c, nil
}

// Do not queue another request behind a blocked SELECT. A failed step uses
// its slot: neither an ambiguous response nor a failed bind permits retry.
func (c *supervisorCapture) consume(expected captureStage) bool {
	if c == nil || !c.mu.TryLock() {
		return false
	}
	stage := c.stage
	c.stage = captureSpent
	if expected == captureSpent || stage != expected || !time.Now().Before(c.until) {
		c.mu.Unlock()
		return false
	}
	return true
}

// Called by the independent supervisor after its own cutBefore and before
// the child is given the watch. A different epoch, link or hold cannot join.
func (c *supervisorCapture) bind(ctx context.Context, w rollbackWatch) error {
	if !c.consume(captureBind) {
		return ErrPending
	}
	defer c.mu.Unlock()
	p := w.Plan
	now := time.Now()
	remaining := p.Until.Sub(now)
	hold, err := sealActivation(c.target.Intent)
	if err != nil || ctx == nil || ctx.Err() != nil || p.Hold != hold || p.Link != c.target.Link ||
		p.Epoch != c.epoch || p.Approval == [32]byte{} || p.Approval == p.Epoch ||
		w.ID == [32]byte{} || w.ID == p.Epoch || w.ID == p.Approval ||
		p.Until != p.Until.UTC() || remaining > 15*time.Second || remaining <= 0 {
		return ErrPending
	}
	c.record.Bound.Watch = w
	c.until = now.Add(remaining) // retain a monotonic bound even if the wall clock moves
	c.stage = captureInserted
	return nil
}

func (c *supervisorCapture) seen(id string) bool {
	if !validID(id) || id == c.insertID || id == c.undoID || id == c.record.Preflight.ID {
		return true
	}
	for _, prior := range c.waitIDs {
		if prior == id {
			return true
		}
	}
	for _, read := range c.record.Reads {
		if id == read.ID {
			return true
		}
	}
	return false
}

func (c *supervisorCapture) read(ctx context.Context, q cycleSelection) ([]byte, error) {
	var step captureStage
	switch q.cut {
	case cutBefore:
		step = captureBefore
	case cutInserted:
		step = captureInserted
	case cutRemoved:
		step = captureRemoved
	}
	if !c.consume(step) {
		return nil, ErrPending
	}
	defer c.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || q.intent != c.target.Intent ||
		c.seen(q.id) || (q.cut == cutRemoved && q.rows != c.after.Rows) {
		return nil, ErrPending
	}
	if _, err := q.encode(); err != nil {
		return nil, ErrPending
	}
	if q.ready != nil {
		// Keep the capture slot locked and spent across intermediate SELECTs.
		// Only the transport can rotate a challenge after an exact lagging cut.
		q.ready.reserve = func(prior, next string) bool {
			if c.seen(prior) || c.seen(next) || prior == next {
				return false
			}
			c.waitIDs = append(c.waitIDs, prior)
			return true
		}
		defer func() { q.ready.reserve = nil }()
	}
	ctx, cancel := context.WithDeadline(ctx, c.until)
	defer cancel()
	raw, err := c.source(ctx, q)
	if err != nil {
		return nil, ErrPending
	}
	q.id = q.finalID()
	wire, err := q.encode()
	if err != nil || c.seen(q.id) {
		return nil, ErrPending
	}
	want, err := q.intent.cycleProjection(q.cut, q.rows)
	if err != nil {
		return nil, ErrPending
	}
	cut, err := parseCycleReply(q.intent, q.cut, q.rows, q.id, raw, want)
	if err != nil || ctx.Err() != nil {
		return nil, ErrPending
	}
	switch q.cut {
	case cutBefore:
		c.stage = captureBind
	case cutInserted:
		c.after, c.stage = cut, captureUndo
	case cutRemoved:
		a := c.after
		if !uniqueOVSIDs(a.Current.Versions[0], a.Current.Versions[1], a.PortVersion, a.IntfVersion,
			cut.Current.Versions[0], cut.Current.Versions[1]) {
			return nil, ErrPending
		}
		c.restored, c.stage = cut, captureFinish
	}
	// The runtime gets its own buffer. Preserve the original JSON frame
	// (including object whitespace), not a decoded and re-encoded summary.
	c.record.Reads[q.cut] = OVSRead{q.id, fmt.Sprintf("%x", sha256.Sum256(wire)), bytes.Clone(raw)}
	return raw, nil
}

// Passively observe a verified reply, never a grant. Reconstruct the
// supervisor's exact request and durable fence before retaining the bytes.
func (c *supervisorCapture) withdrawn(order switchOrder, raw []byte) error {
	if !c.consume(captureUndo) {
		return ErrPending
	}
	defer c.mu.Unlock()
	if order.watch != c.record.Bound.Watch || order.current != c.after {
		return ErrPending
	}
	undo, err := order.transaction(c.target, supervisorWithdraw)
	if err != nil || c.seen(undo.id) {
		return ErrPending
	}
	if _, err := undo.result(raw); err != nil {
		return ErrPending
	}
	c.undoID = undo.id
	c.record.Bound = order.binding()
	c.record.UndoSHA256 = fmt.Sprintf("%x", sha256.Sum256(undo.request))
	c.record.UndoReply = bytes.Clone(raw)
	c.stage = captureRemoved
	return nil
}

// Match the actual ordinary or after-loss digest; never promote one to the
// other. Capture cannot clear the pending markers or return a success code.
func (c *supervisorCapture) finish(e operatorEvidence) (supervisorReadback, error) {
	if !c.consume(captureFinish) {
		return supervisorReadback{}, ErrPending
	}
	defer c.mu.Unlock()
	r := c.record
	if !e.matchesRemoval(r.Bound, c.after, c.restored) {
		return supervisorReadback{}, ErrPending
	}
	r.Evidence = e
	c.record = supervisorReadback{}
	return r, nil
}

// Also used when a local administrator compares a retained readback with
// both original journals. No clocks or live capabilities are reconstructed.
func (e operatorEvidence) matchesRemoval(bound guardedRows, after, restored removalPin) bool {
	var zero [32]byte
	if (e.Ordinary == zero) == (e.AfterLoss == zero) {
		return false
	}
	if e.Ordinary != zero {
		return e.Ordinary == isolatedRemovalDigest(bound, after, restored)
	}
	return e.AfterLoss == digest(struct {
		Scope         string
		Bound         guardedRows
		Before, After removalPin
	}{"fnos-lxc-isolated-child-loss/v1", bound, after, restored})
}
