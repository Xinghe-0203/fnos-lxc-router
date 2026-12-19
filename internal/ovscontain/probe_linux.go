package ovscontain

import (
	"context"
	"crypto/rand"
	"errors"
	"math"
	"runtime"
	"time"
)

var errProbePending = errors.New("未核实本轮隔离单客户端限时许可及撤销；保留外部隔离和原始记录，禁止重试")

// Provisioned by a distinct owner and independent guardian after the
// rehearsal has been withdrawn. Not a method on a DROP guard. The owner
// continuously reserves both veth ends, the management path and an isolated
// physical segment. Its callbacks cannot change any permit parameter.
type probeAuthority struct {
	keys   probeKeys
	ledger custodyLedger
	// Re-measure from independently held descriptors + live registry.
	// Require both the positive grant and the external isolation lease.
	measure func(context.Context, bool) (probePlan, error)
	// Ownership-only check for narrowing permissions, even after cancellation
	// or revocation. A fresh local cut is still mandatory.
	retain func(context.Context) (probePlan, error)
	// Distinct owner transitions a guarded device to the approved isolated
	// topology while both sets are empty. It owns disconnect/OVS cleanup.
	attach func(context.Context, probeObjects, uint32) error
	// Wake already-isolated witnesses and await completion; no raw socket or
	// mutable packet data crosses this boundary. Traffic evidence belongs to
	// the independent observers, not to probeResult.
	sample func(context.Context, [32]byte) error
}

type probeResult struct {
	Scope              [32]byte
	Objects            probeObjects
	Prearmed, Reclosed uint32
}

type probeExchange func(context.Context, probePlan, bool, probeRequest) [][]byte

type probeRound struct {
	p        probePlan
	a        probeAuthority
	exchange probeExchange
	detached bool
	seq      uint32
	deadline time.Time
}

func runProbe(ctx context.Context, g probeGrant, a probeAuthority, x probeExchange) (probeResult, error) {
	var none probeResult
	p := g.Plan
	if ctx == nil || ctx.Err() != nil || x == nil || a.measure == nil || a.retain == nil || a.attach == nil || a.sample == nil ||
		a.ledger.identity != p.Ledger || !g.valid(a.keys) {
		return none, errProbePending
	}
	now := time.Now()
	left := p.Expires.Sub(now)
	if now.Before(p.NotBefore) || left < probeTTL+time.Second || left > time.Minute {
		return none, errProbePending
	}
	var seed [4]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return none, errProbePending
	}
	r := probeRound{p: p, a: a, exchange: x, detached: true, seq: 1 + (native.Uint32(seed[:]) & 0x7fffffff), deadline: now.Add(left)}
	ctx, cancel := context.WithDeadline(ctx, r.deadline)
	defer cancel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !r.current(ctx, false) || !a.ledger.consume(ctx, p.Challenge, p.digest()) || !r.current(ctx, false) {
		return none, errProbePending
	}

	base := r.generation(ctx)
	if base == 0 || base > math.MaxUint32-3 || !r.hooks(ctx, false) || !r.current(ctx, false) ||
		!r.commit(ctx, probeStage, base) {
		return none, errProbePending
	}
	gen := base + 1
	closed := r.inspect(ctx, gen, false)
	if !closed.valid() || !r.current(ctx, false) || a.attach(ctx, closed, gen) != nil {
		return none, errProbePending
	}
	r.detached = false
	if !r.current(ctx, false) || r.inspect(ctx, gen, false) != closed || !r.current(ctx, false) ||
		!time.Now().Add(probeTTL).Before(r.deadline) || !time.Now().Add(probeTTL).Before(p.Expires) {
		return none, errProbePending
	}
	return r.window(ctx, gen, closed)
}

func (r *probeRound) current(ctx context.Context, retract bool) bool {
	if ctx.Err() != nil || !r.a.ledger.hold(func(int) bool { return true }) {
		return false
	}
	var got probePlan
	var err error
	if retract {
		got, err = r.a.retain(ctx)
	} else {
		got, err = r.a.measure(ctx, r.detached)
	}
	now := time.Now()
	return err == nil && got == r.p && ctx.Err() == nil && now.Before(r.p.Link.Until) &&
		(retract || (!now.Before(r.p.NotBefore) && now.Before(r.p.Expires) && now.Before(r.deadline)))
}

// A missing positive ACK is UNKNOWN. Even then attempt exactly one
// withdrawal if (and only if) the independently re-read handles, generation,
// hooks, rules, owner and complete short-lived key sets still match.
// Cancellation of the caller is never allowed to cancel this narrower check.
// The durable external fence, kernel expiry and absolute time bounds remain
// mandatory if the worker or its transport disappear entirely.
func (r *probeRound) window(ctx context.Context, gen uint32, closed probeObjects) (result probeResult, err error) {
	if ctx.Err() != nil {
		return probeResult{}, errProbePending
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if !r.current(cleanup, true) || r.inspect(cleanup, gen+1, true) != closed || !r.current(cleanup, true) ||
			!r.commit(cleanup, probeRetract, gen+1) || r.inspect(cleanup, gen+2, false) != closed ||
			!r.current(cleanup, true) || ctx.Err() != nil || err != nil || !r.current(ctx, false) {
			result, err = probeResult{}, errProbePending
			return
		}
		result = probeResult{r.p.digest(), closed, gen, gen + 2}
	}()
	// Leave half of the kernel budget for withdrawal. This software
	// deadline is not what enforces expiry on process loss.
	window, cancel := context.WithTimeout(ctx, probeTTL/2)
	defer cancel()
	if !r.commit(window, probeAdmit, gen) || r.inspect(window, gen+1, true) != closed || !r.current(window, false) ||
		r.a.sample(window, r.p.Challenge) != nil || !r.current(window, false) {
		return probeResult{}, errProbePending
	}
	return probeResult{}, nil
}

func (r *probeRound) ask(ctx context.Context, op probeOp, h, gen uint32) (probeRequest, [][]byte) {
	q := probeRequest{op, r.seq, gen, h}
	if ctx.Err() != nil || q.seq == 0 || q.end() < q.seq || q.end() == math.MaxUint32 {
		return q, nil
	}
	r.seq = q.end() + 1
	frames := r.exchange(ctx, r.p, r.detached, q)
	if ctx.Err() != nil || len(frames) == 0 || len(frames) > 3 {
		return q, nil
	}
	if op == probeHook || op == probeMembers || op == probeRule {
		if !r.p.done(frames[len(frames)-1], q.seq) {
			return q, nil
		}
		return q, frames[:len(frames)-1]
	}
	if len(frames) != 1 {
		return q, nil
	}
	return q, frames
}

func (r *probeRound) commit(ctx context.Context, op probeOp, gen uint32) bool {
	q, v := r.ask(ctx, op, 0, gen)
	return len(v) == 1 && committed(v[0], q.end(), r.p.Link.Port)
}

func (r *probeRound) generation(ctx context.Context) uint32 {
	q, v := r.ask(ctx, probeGeneration, 0, 0)
	if len(v) != 1 {
		return 0
	}
	return generation(v[0], q.seq, r.p.Link.Port)
}

func (r *probeRound) hooks(ctx context.Context, present bool) bool {
	for h := range uint32(2) {
		q, v := r.ask(ctx, probeHook, h, 0)
		if v == nil || (!present && len(v) != 0) ||
			(present && (len(v) != 1 || !r.p.Link.inspectHook(v[0], q.seq, h, r.p.table()))) {
			return false
		}
	}
	return true
}

func (r *probeRound) inspect(ctx context.Context, gen uint32, active bool) probeObjects {
	var o, none probeObjects
	if gen == 0 || r.generation(ctx) != gen {
		return none
	}
	p := r.p
	table := p.table()
	q, v := r.ask(ctx, probeTable, 0, 0)
	if len(v) != 1 {
		return none
	}
	o.Table = p.Link.inspectTable(v[0], q.seq, gen, table, 4)
	if o.Table == 0 {
		return none
	}
	for h := range uint32(2) {
		q, v = r.ask(ctx, probeChain, h, 0)
		if len(v) != 1 {
			return none
		}
		o.Chains[h] = p.Link.inspectChain(v[0], q.seq, gen, h, table, 1)
		if o.Chains[h] == 0 {
			return none
		}
		q, v = r.ask(ctx, probeSet, h, 0)
		if len(v) != 1 {
			return none
		}
		o.Sets[h] = p.checkSet(v[0], q, gen, active)
		if o.Sets[h] == 0 {
			return none
		}
		q, v = r.ask(ctx, probeRule, h, 0)
		if len(v) != 1 {
			return none
		}
		o.Rules[h] = p.checkRule(v[0], q, gen)
		if o.Rules[h] == 0 {
			return none
		}
		q, v = r.ask(ctx, probeMembers, h, 0)
		if v == nil || !p.checkMembers(v, q, gen, active) {
			return none
		}
	}
	if !o.valid() || !r.hooks(ctx, true) || r.generation(ctx) != gen {
		return none
	}
	return o
}
